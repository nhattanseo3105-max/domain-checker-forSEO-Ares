import copy
import getpass
import hashlib
import hmac
import html
import logging
import os
import re
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from datetime import date, datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
from functools import wraps

import requests
import whois
from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from bson import ObjectId
    from pymongo import MongoClient, UpdateOne
    from pymongo.errors import DuplicateKeyError, PyMongoError
except ImportError:  # chưa cài pymongo → chỉ dùng được APP_USERS + quy tắc mặc định
    MongoClient = UpdateOne = ObjectId = None

    class PyMongoError(Exception):
        pass

    class DuplicateKeyError(PyMongoError):
        pass

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("domain-checker")

app = Flask(__name__)
# Render đứng sau proxy → lấy đúng IP / scheme thật của client
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


def _int_env(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _float_env(name, default):
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# ==========================================
# CẤU HÌNH
# ==========================================
CF_API_TOKEN = os.environ.get("CF_API_TOKEN", "")
CF_ACCOUNT_ID = os.environ.get("CF_ACCOUNT_ID", "")
CF_MIN_INTERVAL = _float_env("CF_MIN_INTERVAL", 0.35)      # giây giữa 2 lần gọi CF (tránh rate limit)

# GoDaddy API v3 (chỉ đọc) — token đặt ở biến môi trường GODADDY_PAT (scope domains.domain:read)
GODADDY_PAT = os.environ.get("GODADDY_PAT", "").strip()
GODADDY_MIN_INTERVAL = _float_env("GODADDY_MIN_INTERVAL", 1.1)   # GoDaddy giới hạn 60 req/phút/token
GD_VAT_RATE = _float_env("GD_VAT_RATE", 0.08)              # VAT cộng sẵn vào giá (8%)
GD_USD_VND = _float_env("GD_USD_VND", 27000)               # tỷ giá quy đổi 1 USD = ? VNĐ
GD_CACHE_TTL = _int_env("GD_CACHE_TTL", 300)               # cache giá trong RAM (giây)

IS_RENDER = bool(os.environ.get("RENDER"))
_secret = os.environ.get("SECRET_KEY", "")
if not _secret:
    _secret = secrets.token_hex(32)
    log.warning("SECRET_KEY chưa được đặt → dùng khóa ngẫu nhiên; phiên đăng nhập sẽ mất mỗi lần restart. "
                "Hãy đặt SECRET_KEY cố định trong Environment của Render.")

app.config.update(
    SECRET_KEY=_secret,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_RENDER,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=_int_env("SESSION_HOURS", 12)),
    MAX_CONTENT_LENGTH=512 * 1024,
)

API_LIMIT_PER_MIN = _int_env("API_LIMIT_PER_MIN", 120)     # số lượt /api/check mỗi user mỗi phút
LOGIN_MAX_FAILS = _int_env("LOGIN_MAX_FAILS", 5)           # số lần sai tối đa
LOGIN_WINDOW_SEC = _int_env("LOGIN_WINDOW_SEC", 600)       # trong khoảng thời gian này
LOOKUP_BUDGET_SEC = _int_env("LOOKUP_BUDGET_SEC", 22)      # tổng thời gian tối đa tra cứu 1 domain

HTTP_HEADERS = {
    "User-Agent": "DomainBuyChecker/2.0",
    "Accept": "application/rdap+json, application/json;q=0.9, */*;q=0.5",
}


# ==========================================
# ĐĂNG NHẬP / BẢO MẬT
# ==========================================
def load_users():
    """APP_USERS="user1:secret1;user2:secret2"  (secret = hash werkzeug hoặc mật khẩu thường)"""
    users = {}
    for item in os.environ.get("APP_USERS", "").split(";"):
        item = item.strip()
        if ":" not in item:
            continue
        name, secret = item.split(":", 1)
        name, secret = name.strip(), secret.strip()
        if name and secret:
            users[name] = secret
    return users


USERS = load_users()
if not USERS:
    log.info("APP_USERS chưa được cấu hình → chỉ dùng tài khoản lưu trong MongoDB "
             "(nếu MongoDB lỗi, app sẽ từ chối mọi truy cập — fail-closed).")

_DUMMY_HASH = generate_password_hash("dummy-password")


# ==========================================
# MONGODB ATLAS  (users · đuôi cấm/cho phép · domain cấm)
# ==========================================
# Khuyến nghị: đặt MONGODB_URI trong Environment của Render thay vì để trong code.
MONGODB_URI = os.environ.get("MONGODB_URI") or (
    "mongodb+srv://nhattanseo3105_db_user:HeSauzpD4Vn3fbfA@cluster0.lhnikju.mongodb.net/?appName=Cluster0"
)
MONGODB_DB = os.environ.get("MONGODB_DB", "domain_checker")

ADMIN_USERNAME = "admin"                      # CHỈ tài khoản tên "admin" mới có quyền quản trị
DEFAULT_ADMIN_PASSWORD = os.environ.get("ADMIN_DEFAULT_PASSWORD") or "ares#3105"

REGISTRARS = ["Namecheap", "GoDaddy", "Dynadot", "Spaceship", "SAV"]
RULE_REGISTRARS = REGISTRARS + ["Regery", "HostHongKong"]

KW_ACTIVE, KW_DISABLED = "active", "disabled"          # trạng thái keyword cấm theo nhà cung cấp
KW_MAX_PER_PROVIDER = 5000
NOTICE_DEFAULT_TITLE = "Thông báo từ admin"
NOTICE_TITLE_MAX, NOTICE_CONTENT_MAX = 120, 5000

# Cấu hình mặc định (khớp logic cũ). Admin có thể chỉnh trong tab "Đuôi cấm / cho phép".
#   banned   : ".uk" = cả đuôi .uk và mọi .xx.uk · ".co.uk" = đúng đuôi đó · "*.uk" = mọi .xx.uk (không gồm .uk thuần)
#   allowed  : đuôi cho phép đặc biệt (thắng khi cùng mức hoặc cụ thể hơn đuôi bị cấm)
#   keywords : ".in:india" = đuôi .in mà tên domain chứa "india" thì cấm
DEFAULT_RULES = {
    "Namecheap": {
        "banned": [".ch", ".li", ".cn", ".au", ".fr", ".ca", ".eu", ".eco", ".uk"],
        "allowed": ["*.uk"],                 # chỉ cấm .uk thuần; .co.uk .org.uk ... được phép
        "keywords": [".in:india"],
    },
    "GoDaddy": {"banned": [".in", ".cz", ".eu", ".dk"], "allowed": [], "keywords": []},   # .in = tất cả .in
    "Dynadot": {"banned": [".it", ".org"], "allowed": [], "keywords": []},
    "Spaceship": {"banned": [".de"], "allowed": [".uk", ".my"], "keywords": []},
    "SAV": {"banned": [], "allowed": [], "keywords": []},
    "Regery": {"banned": [], "allowed": [], "keywords": []},
    "HostHongKong": {"banned": [], "allowed": [], "keywords": []},
}

_db_state = {"client": None, "db": None, "fail_ts": -1e9}
_db_lock = threading.Lock()


def _now():
    return datetime.utcnow()


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(dt, datetime) else None


def _ensure_extra_schema(db):
    """Index cho 2 tính năng: từ khóa cấm theo nhà cung cấp + thông báo popup.
    Chỉ TẠO MỚI collection/index (idempotent, không đụng dữ liệu cũ). Lỗi ở đây chỉ được log,
    không được làm hỏng kết nối DB / đăng nhập của phần còn lại."""
    try:
        # 1 keyword (đã normalize) chỉ xuất hiện 1 lần trong cùng 1 nhà cung cấp
        db.provider_banned_keywords.create_index(
            [("provider", 1), ("normalized_keyword", 1)], unique=True, name="uniq_provider_keyword")
        # tối đa 1 thông báo đang bật tại một thời điểm (ép ở tầng DB, chống race giữa 2 request)
        db.admin_notifications.create_index(
            "is_active", unique=True, partialFilterExpression={"is_active": True}, name="uniq_active_notice")
        # lịch sử đề xuất của Cart Checker: Mongo tự xóa khi tới expires_at (TTL index)
        db.cart_history.create_index("expires_at", expireAfterSeconds=0, name="ttl_cart_history")
        db.cart_history.create_index([("user", 1), ("key", 1)], unique=True, name="uniq_cart_history_key")
    except PyMongoError as e:
        log.error("Không tạo được index cho keyword cấm / thông báo (tính năng vẫn chạy, "
                  "nhưng hãy kiểm tra quyền createIndex): %s", e)


def _ensure_schema(db):
    db.users.create_index("username_lower", unique=True)
    db.domain_blocks.create_index("domain", unique=True)
    db.tld_rules.create_index("registrar", unique=True)
    _ensure_extra_schema(db)
    now = _now()
    if db.users.find_one({"username_lower": ADMIN_USERNAME}, {"_id": 1}) is None:
        try:
            db.users.insert_one({
                "username": ADMIN_USERNAME, "username_lower": ADMIN_USERNAME,
                "password_hash": generate_password_hash(DEFAULT_ADMIN_PASSWORD),
                "pv": secrets.token_hex(4), "default_pw": True,
                "created_at": now, "updated_at": now, "created_by": "system",
            })
            log.warning("Đã tạo tài khoản admin mặc định — hãy đổi mật khẩu sau khi đăng nhập.")
        except DuplicateKeyError:
            pass
    for reg in RULE_REGISTRARS:
        if db.tld_rules.find_one({"registrar": reg}, {"_id": 1}) is None:
            try:
                db.tld_rules.insert_one({"registrar": reg, **copy.deepcopy(DEFAULT_RULES[reg]),
                                         "updated_at": now, "updated_by": "system"})
            except DuplicateKeyError:
                pass


def get_db():
    """Trả về database (hoặc None nếu chưa kết nối được; tự thử lại mỗi 20 giây)."""
    if _db_state["db"] is not None:
        return _db_state["db"]
    if MongoClient is None or not MONGODB_URI:
        return None
    with _db_lock:
        if _db_state["db"] is not None:
            return _db_state["db"]
        now = time.monotonic()
        if now - _db_state["fail_ts"] < 20:
            return None
        try:
            client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=6000, connectTimeoutMS=6000,
                                 appname="domain-checker")
            client.admin.command("ping")
            db = client[MONGODB_DB]
            _ensure_schema(db)
            _db_state.update(client=client, db=db)
            log.info("Đã kết nối MongoDB Atlas (db=%s)", MONGODB_DB)
            return db
        except Exception as e:  # noqa: BLE001
            _db_state["fail_ts"] = now
            log.error("Không kết nối được MongoDB (%s)", type(e).__name__)
            return None


# ---------- người dùng ----------
_user_cache = {}                      # username -> (monotonic_ts, pv)
_user_cache_lock = threading.Lock()
USER_CACHE_TTL = 15


def _clear_user_cache():
    with _user_cache_lock:
        _user_cache.clear()


def auth_ready():
    return bool(USERS) or get_db() is not None


def find_user(username):
    """→ {username, secret, pv, source} | None.  MongoDB trước, rồi APP_USERS (env) làm dự phòng."""
    name = (username or "").strip()
    if not name:
        return None
    db = get_db()
    if db is not None:
        try:
            doc = db.users.find_one({"username_lower": name.lower()})
            if doc:
                return {"username": doc["username"], "secret": doc.get("password_hash", ""),
                        "pv": doc.get("pv", ""), "source": "db"}
        except PyMongoError as e:
            log.error("Lỗi đọc user từ MongoDB: %s", e)
    secret = USERS.get(name)
    if secret is not None:
        return {"username": name, "secret": secret, "pv": "env", "source": "env"}
    return None


def authenticate(username, password):
    rec = find_user(username)
    if rec is None:
        check_password_hash(_DUMMY_HASH, password)   # giữ thời gian xử lý gần như nhau
        return None
    stored = rec["secret"]
    if stored.startswith(("scrypt:", "pbkdf2:")):
        ok = check_password_hash(stored, password)
    else:
        ok = hmac.compare_digest(stored.encode("utf-8"), password.encode("utf-8"))
    return rec if ok else None


def verify_password(username, password):
    return authenticate(username, password) is not None


def _session_user_pv(user):
    """→ (found, pv); found=None nếu lỗi DB."""
    err = False
    db = get_db()
    if db is not None:
        try:
            doc = db.users.find_one({"username": user}, {"pv": 1})
            if doc:
                return True, doc.get("pv", "")
        except PyMongoError as e:
            log.error("Lỗi kiểm tra phiên: %s", e)
            err = True
    if user in USERS:
        return True, "env"
    return (None if err else False), None


def session_valid():
    """Phiên còn hiệu lực? (user vẫn tồn tại và chưa bị đổi mật khẩu / xóa bởi admin)"""
    user = session.get("user")
    if not user:
        return False
    want = session.get("pv", "env")
    now = time.monotonic()
    with _user_cache_lock:
        hit = _user_cache.get(user)
    if hit and now - hit[0] < USER_CACHE_TTL:
        return hit[1] == want
    found, pv = _session_user_pv(user)
    if found is None:                                  # lỗi DB → dùng cache cũ nếu có
        return bool(hit) and hit[1] == want
    with _user_cache_lock:
        if found:
            _user_cache[user] = (now, pv)
        else:
            _user_cache.pop(user, None)
    return bool(found) and pv == want


def is_admin():
    return session.get("user") == ADMIN_USERNAME


_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _validate_username(name):
    if not _USERNAME_RE.match(name or ""):
        return "Tên đăng nhập 3–32 ký tự, chỉ gồm chữ, số, _ . -"
    if name.lower() == ADMIN_USERNAME:
        return 'Tên "admin" được dành riêng'
    return None


def _validate_password(pw):
    if not pw or len(pw) < 6:
        return "Mật khẩu tối thiểu 6 ký tự"
    if len(pw) > 128:
        return "Mật khẩu tối đa 128 ký tự"
    return None


# ---------- cấu hình đuôi cấm / domain cấm (cache có TTL) ----------
_SUFFIX_RE = re.compile(r"^\*?(?:\.[a-z0-9-]{1,63}){1,3}$")
_KEYWORD_RE = re.compile(r"^[a-z0-9-]{1,63}$")


def _split_tokens(items):
    if isinstance(items, str):
        items = [items]
    out = []
    for it in items or []:
        out += [t for t in re.split(r"[\s,;]+", str(it)) if t]
    return out


def normalize_suffix(tok):
    s = str(tok).strip().lower()
    wild = s.startswith("*")
    s = s.lstrip("*").strip(".")
    if not s:
        return None
    s = ("*" if wild else "") + "." + s
    return s if _SUFFIX_RE.match(s) else None


def normalize_keyword(tok):
    tld, _, kw = str(tok).strip().lower().partition(":")
    tld = normalize_suffix(tld)
    kw = kw.strip()
    if not tld or tld.startswith("*") or not _KEYWORD_RE.match(kw):
        return None
    return f"{tld}:{kw}"


def clean_banned_keyword(raw):
    """Keyword cấm theo nhà cung cấp → (keyword hiển thị, keyword normalize, lỗi).
    Trim; normalize = chữ thường nên "Bitcoin" và "bitcoin" là CÙNG một keyword.
    Keyword được so khớp với tên domain nên chỉ nhận a-z, 0-9 và dấu gạch ngang (giống từ khóa đuôi:từ khóa)."""
    if not isinstance(raw, str):
        return None, None, "Keyword không hợp lệ"
    kw = raw.strip()
    if not kw:
        return None, None, "Keyword không được để trống"
    norm = kw.lower()
    if not _KEYWORD_RE.match(norm):
        return None, None, "Keyword chỉ gồm chữ a-z, số 0-9 và dấu gạch ngang (-), tối đa 63 ký tự, không có khoảng trắng"
    return kw, norm, None


def _banned_keyword_hit(domain, full_suffix, keywords):
    """Keyword (nếu có) nằm trong phần TÊN của domain (bỏ đuôi, vd 'india-shop' của 'india-shop.in')."""
    if not keywords:
        return ""
    name = domain[:-len(full_suffix)] if full_suffix and domain.endswith(full_suffix) else domain
    for kw in keywords:
        if kw in name:
            return "Tên domain chứa từ khóa bị cấm"          # không lộ keyword cho user thường
    return ""


def _clean_list(items, fn):
    good, bad = [], []
    for tok in _split_tokens(items):
        v = fn(tok)
        if v is None:
            bad.append(tok)
        elif v not in good:
            good.append(v)
    return sorted(good), bad


def extract_domains(text):
    out, seen = [], set()
    for tok in re.split(r"[\s,;|]+", str(text or "").lower()):
        tok = re.sub(r"^[a-z]+://", "", tok).split("/")[0].split(":")[0]
        if tok.startswith("www."):
            tok = tok[4:]
        tok = tok.rstrip(".")
        if tok and tok not in seen and DOMAIN_RE.match(tok):
            seen.add(tok)
            out.append(tok)
    return out


def _compile_rule(banned, allowed, keywords):
    kws = []
    for k in keywords or []:
        tld, _, kw = str(k).partition(":")
        if tld and kw:
            kws.append((tld, kw))
    return {"banned": set(banned or []), "allowed": set(allowed or []), "keywords": kws}


def _rule_to_lists(rule):
    return {"banned": sorted(rule["banned"]), "allowed": sorted(rule["allowed"]),
            "keywords": [f"{t}:{k}" for t, k in rule["keywords"]]}


def _default_config():
    return ({r: _compile_rule(**DEFAULT_RULES[r]) for r in RULE_REGISTRARS}, {})


_cfg = {"ts": -1e9, "rules": None, "blocks": None, "kw": None}   # kw: {registrar: tuple(keyword đang bật)}
_cfg_lock = threading.Lock()
CFG_TTL = 20


def _invalidate_config():
    with _cfg_lock:
        _cfg["ts"] = -1e9


def get_config(force=False):
    """→ (rules{registrar: rule}, blocks{domain: set(registrars)}) — cache 20s, tự nạp lại khi admin sửa."""
    now = time.monotonic()
    with _cfg_lock:
        if not force and _cfg["rules"] is not None and now - _cfg["ts"] < CFG_TTL:
            return _cfg["rules"], _cfg["blocks"]
        db = get_db()
        if db is None:
            _cfg["verified"] = False
            if _cfg["rules"] is None:
                _cfg["rules"], _cfg["blocks"] = _default_config()
            if _cfg["kw"] is None:
                _cfg["kw"] = {}
            _cfg["ts"] = now - CFG_TTL + 5                       # thử lại sau ~5 giây
            return _cfg["rules"], _cfg["blocks"]
        try:
            rules, _ = _default_config()
            for doc in db.tld_rules.find({}):
                reg = doc.get("registrar")
                if reg in rules:
                    rules[reg] = _compile_rule(doc.get("banned"), doc.get("allowed"), doc.get("keywords"))
            blocks = {}
            for doc in db.domain_blocks.find({}, {"domain": 1, "registrars": 1}):
                if doc.get("registrars"):
                    blocks[doc["domain"]] = set(doc["registrars"])
            kw_acc = {}
            for doc in db.provider_banned_keywords.find({"status": KW_ACTIVE}, {"provider": 1, "normalized_keyword": 1}):
                if doc.get("provider") in rules and doc.get("normalized_keyword"):
                    kw_acc.setdefault(doc["provider"], []).append(doc["normalized_keyword"])
            _cfg.update(rules=rules, blocks=blocks, kw={p: tuple(v) for p, v in kw_acc.items()}, ts=now, verified=True)
        except PyMongoError as e:
            _cfg["verified"] = False
            log.error("Lỗi nạp cấu hình từ MongoDB: %s", e)
            if _cfg["rules"] is None:
                _cfg["rules"], _cfg["blocks"] = _default_config()
            if _cfg["kw"] is None:
                _cfg["kw"] = {}
            _cfg["ts"] = now - CFG_TTL + 5
        return _cfg["rules"], _cfg["blocks"]


def get_provider_keywords():
    """→ {registrar: tuple(keyword đã normalize, đang bật)} — dùng chung cache với get_config()."""
    get_config()
    return _cfg["kw"] or {}


def rules_summary():
    rules, _ = get_config()
    out = []
    for reg in RULE_REGISTRARS:
        r = rules[reg]
        lines = []
        if r["banned"]:
            lines.append("Cấm: " + " ".join(sorted(r["banned"])))
        if r["allowed"]:
            lines.append("Cho phép đặc biệt: " + " ".join(sorted(r["allowed"])))
        for tld, kw in r["keywords"]:
            lines.append(f'Cấm {tld} chứa "{kw}"')
        out.append({"name": reg, "lines": lines or ["Chưa có lưu ý · luôn cho phép"]})
    return out


# ---------- cài đặt kiểm tra (admin bật/tắt cho TẤT CẢ user) ----------
CHECK_OPTIONS = [
    ("check_buy", "Khả năng mua (theo registrar)"),
    ("check_registrar", "Nhà đăng ký (Registrar)"),
    ("check_dates", "Ngày đăng ký"),
    ("check_cf", "Cloudflare Banned"),
    ("check_hold", "Trạng thái Domain (Hold / Lock)"),
]
CHECK_OPTION_KEYS = [k for k, _ in CHECK_OPTIONS]
_opt_cache = {"ts": -1e9, "val": None}
_opt_lock = threading.Lock()
OPT_TTL = 10


def _invalidate_check_options():
    with _opt_lock:
        _opt_cache["ts"] = -1e9


def get_check_options(force=False):
    """→ {check_xxx: bool}  True = admin cho phép user tick mục này. Mục nào admin không chọn → False.
    Chưa cấu hình / MongoDB lỗi → dùng giá trị cache cũ hoặc mặc định (cho phép tất cả)."""
    now = time.monotonic()
    with _opt_lock:
        if not force and _opt_cache["val"] is not None and now - _opt_cache["ts"] < OPT_TTL:
            return dict(_opt_cache["val"])
        val = {k: True for k in CHECK_OPTION_KEYS}
        db = get_db()
        if db is None:
            if _opt_cache["val"] is not None:
                val = dict(_opt_cache["val"])
            _opt_cache["ts"] = now - OPT_TTL + 3
            _opt_cache["val"] = val
            return dict(val)
        try:
            doc = db.app_settings.find_one({"_id": "check_options"}) or {}
            saved = doc.get("options") or {}
            for k in CHECK_OPTION_KEYS:
                if k in saved:
                    val[k] = bool(saved[k])
            _opt_cache.update(ts=now, val=val)
        except PyMongoError as e:
            log.error("Lỗi đọc cài đặt kiểm tra từ MongoDB: %s", e)
            if _opt_cache["val"] is not None:
                val = dict(_opt_cache["val"])
            _opt_cache["ts"] = now - OPT_TTL + 3
            _opt_cache["val"] = val
        return dict(val)


class RateLimiter:
    """Sliding window trong RAM (đủ dùng cho 1 worker)."""

    def __init__(self):
        self._hits = {}
        self._lock = threading.Lock()

    def _prune(self, key, window, now):
        q = [t for t in self._hits.get(key, []) if now - t < window]
        if q:
            self._hits[key] = q
        else:
            self._hits.pop(key, None)
        return q

    def blocked(self, key, limit, window):
        with self._lock:
            return len(self._prune(key, window, time.monotonic())) >= limit

    def hit(self, key, window):
        with self._lock:
            now = time.monotonic()
            self._prune(key, window, now)
            self._hits.setdefault(key, []).append(now)

    def clear(self, key):
        with self._lock:
            self._hits.pop(key, None)


login_limiter = RateLimiter()
api_limiter = RateLimiter()
admin_limiter = RateLimiter()
notice_limiter = RateLimiter()


def _csrf_ok(token):
    expected = session.get("csrf")
    if not expected or not token:
        return False
    return hmac.compare_digest(str(expected).encode("utf-8"), str(token).encode("utf-8"))


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not auth_ready():
            return "Chưa kết nối được MongoDB và chưa cấu hình APP_USERS trên server.", 503
        if "user" not in session:
            return redirect(url_for("login"))
        if not session_valid():                      # user bị xóa / đổi mật khẩu → đăng nhập lại
            session.clear()
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def api_guard(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = session.get("user")
        if not auth_ready() or not user:
            return jsonify(error="unauthorized", failed=True), 401
        if not session_valid():
            session.clear()
            return jsonify(error="unauthorized", failed=True), 401
        if not _csrf_ok(request.headers.get("X-CSRF-Token", "")):
            return jsonify(error="csrf", failed=True), 403
        if api_limiter.blocked(user, API_LIMIT_PER_MIN, 60):
            return jsonify(error="rate_limited", failed=True), 429
        api_limiter.hit(user, 60)
        return view(*args, **kwargs)
    return wrapper


def admin_guard(view):
    """Chỉ tài khoản tên "admin" (đã đăng nhập, CSRF hợp lệ) mới gọi được API quản trị."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = session.get("user")
        if not auth_ready() or not user:
            return jsonify(error="unauthorized"), 401
        if not session_valid():
            session.clear()
            return jsonify(error="unauthorized"), 401
        if not _csrf_ok(request.headers.get("X-CSRF-Token", "")):
            return jsonify(error="Phiên không hợp lệ (CSRF) — hãy tải lại trang"), 403
        if user != ADMIN_USERNAME:
            return jsonify(error="Chỉ tài khoản admin mới có quyền thực hiện"), 403
        key = "admin:" + user
        if admin_limiter.blocked(key, 120, 60):
            return jsonify(error="Thao tác quá nhanh, thử lại sau"), 429
        admin_limiter.hit(key, 60)
        return view(*args, **kwargs)
    return wrapper


def user_read_guard(view):
    """API chỉ-đọc cho mọi người dùng ĐÃ ĐĂNG NHẬP (vd lấy thông báo popup).
    Có limiter riêng để không ăn vào hạn mức /api/check của user."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = session.get("user")
        if not auth_ready() or not user:
            return jsonify(success=False, error="unauthorized"), 401
        if not session_valid():
            session.clear()
            return jsonify(success=False, error="unauthorized"), 401
        key = "notice:" + user
        if notice_limiter.blocked(key, 60, 60):
            return jsonify(success=False, error="rate_limited"), 429
        notice_limiter.hit(key, 60)
        return view(*args, **kwargs)
    return wrapper


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data: https://cdn-icons-png.flaticon.com https://cms.spidyhost.com; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    )
    if request.path != "/healthz":
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ==========================================
# VALIDATE DOMAIN
# ==========================================
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)

# ==========================================
# TIÊU CHÍ CẤM THEO REGISTRAR
# ==========================================
# Namecheap: .ch .li .cn .au .fr .ca .eu .eco .uk (chỉ .uk thuần)
#            + .in có chứa "india"
# GoDaddy:   TẤT CẢ .in (kể cả .co.in .net.in ...), .cz .eu .dk
# Dynadot:   .it .org
# Spaceship: .de (cho phép .uk .my)
# SAV:       chưa có lưu ý

# Các danh sách trên là cấu hình MẶC ĐỊNH (xem DEFAULT_RULES bên dưới) — admin chỉnh trực tiếp
# trên website, dữ liệu lưu ở MongoDB.

# Nhãn cấp 2 thường gặp dưới ccTLD (co.uk, org.uk, com.au, co.in, ...)
SECOND_LEVEL_LABELS = {
    "co", "com", "org", "net", "me", "ltd", "plc", "gov", "ac", "edu", "sch", "nic",
    "firm", "gen", "ind", "res", "mil", "info", "biz", "ne", "or", "go", "ed", "id",
    "asn", "web", "nom",
}


def get_tld_parts(domain: str):
    """Trả về (full_suffix, last_tld). Ví dụ: ('.co.uk', '.uk'), ('.in', '.in'), ('.uk', '.uk')
    Chỉ coi là suffix 2 cấp khi TLD là ccTLD 2 ký tự và nhãn liền trước thuộc SECOND_LEVEL_LABELS
    → 'blog.example.uk' vẫn được hiểu là .uk thuần."""
    parts = domain.lower().strip().rstrip(".").split(".")
    if len(parts) < 2:
        return "", ""
    last = "." + parts[-1]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL_LABELS:
        return "." + parts[-2] + "." + parts[-1], last
    return last, last


def _match_banned(full_suffix, last_tld, banned):
    if full_suffix in banned:
        return full_suffix
    if last_tld in banned:
        return last_tld
    return None


def _rule_hit(domain, full_suffix, last_tld, rule):
    """Trả về lý do bị cấm (chuỗi) hoặc "" nếu được phép.
    Mức cụ thể hơn thắng: đuôi đầy đủ (.co.uk) → wildcard (*.uk) → đuôi cuối (.uk).
    Cùng một mức mà có cả cấm lẫn cho phép → cho phép thắng."""
    order = [full_suffix]
    if full_suffix != last_tld:
        order += ["*" + last_tld, last_tld]
    reason = ""
    for c in order:
        if c in rule["allowed"]:
            break
        if c in rule["banned"]:
            if c == last_tld and full_suffix != last_tld:
                reason = f"Cấm đuôi {c} ({full_suffix})"
            elif c.startswith("*"):
                reason = f"Cấm đuôi {full_suffix}"
            else:
                reason = f"Cấm đuôi {c}"
            break
    if not reason:
        for tld, kw in rule["keywords"]:
            if tld in (full_suffix, last_tld) and kw in domain:
                reason = f'Domain {tld} chứa "{kw}"'
                break
    return reason


def check_buyability(domain: str):
    """Trả về ({registrar: {"ok": bool, "reason": str}}, can_buy)
    can_buy = True nếu có ÍT NHẤT 1 registrar cho phép.
    Quy tắc lấy từ MongoDB (admin chỉnh được) + danh sách domain cấm riêng của admin."""
    domain = domain.lower().strip()
    full_suffix, last_tld = get_tld_parts(domain)
    rules, blocks = get_config()
    blocked_regs = blocks.get(domain, ())
    kw_map = get_provider_keywords()
    results = {}
    for reg in REGISTRARS:
        reason = _rule_hit(domain, full_suffix, last_tld, rules[reg])
        if not reason and reg in blocked_regs:
            reason = "Domain nằm trong danh sách cấm nội bộ"
        if not reason:
            reason = _banned_keyword_hit(domain, full_suffix, kw_map.get(reg))
        results[reg] = {"ok": not reason, "reason": reason}
    return results, any(r["ok"] for r in results.values())


def _badge(cls, text):
    return f"<span class='badge {cls}'>{text}</span>"


def format_buyability_html(results, tld_ok, state, cf=None):
    """
    Trạng thái mua cuối cùng cho SEOer:
    - registered   → ĐÃ ĐĂNG KÝ
    - restricted   → KHÔNG MUA ĐƯỢC (Registry Policy)
    - unknown      → CHƯA XÁC ĐỊNH (tra cứu lỗi, cần Retry)
    - unregistered → CÓ THỂ MUA (kèm registrar nào cho / cấm) hoặc KHÔNG MUA ĐƯỢC (CF ban / TLD cấm)
    """
    cf = cf or {}
    if state == "registered":
        return _badge("badge-muted", "ĐÃ ĐĂNG KÝ")
    if state == "restricted":
        return (_badge("badge-danger", "KHÔNG MUA ĐƯỢC")
                + "<div class='buy-reason'>⛔ Bị Registry Policy cấm đăng ký</div>")
    if state == "unknown":
        return (_badge("badge-warning", "CHƯA XÁC ĐỊNH")
                + "<div class='buy-reason'>Hãy thử kiểm tra lại domain này.</div>")
    if cf.get("failed"):
        return (_badge("badge-warning", "CHƯA XÁC ĐỊNH")
                + "<div class='buy-reason'>Hãy thử kiểm tra lại domain này.</div>")

    banned = [(n, i["reason"] or "TLD bị cấm") for n, i in results.items() if not i["ok"]]
    ban_tags = " ".join(
        f"<span class='ban-tag' title='{html.escape(reason, quote=True)}'>{html.escape(name)}</span>"
        for name, reason in banned
    )
    cf_blocked = bool(cf.get("blocked"))

    if tld_ok and not cf_blocked:
        out = [_badge("badge-success", "CÓ THỂ MUA")]
        if banned:
            out.append(f"<div class='buy-reason'>⛔ Cấm tại: {ban_tags}</div>")
        return "".join(out)

    out = [_badge("badge-danger", "KHÔNG MUA ĐƯỢC")]
    if banned:
        out.append(f"<div class='buy-reason'>⛔ Cấm tại: {ban_tags}</div>")
    if cf_blocked:
        detail = {
            1097: "Cloudflare BANNED",
            1095: "Cloudflare chặn thêm domain",
            1116: "Đuôi TLD bị Cloudflare cấm",
        }.get(cf.get("code"), "Cloudflare Banned / TLD bị CF cấm")
        out.append(f"<div class='buy-reason'>⛔ {detail}</div>")
    return "".join(out)


# ==========================================
# 1. XỬ LÝ DỮ LIỆU DOMAIN
# ==========================================
def format_date_short(dt):
    """datetime / ISO string / list → DD/MM/YY"""
    if not dt:
        return None
    if isinstance(dt, (list, tuple)):
        dt = dt[0] if dt else None
    if isinstance(dt, datetime):
        return dt.strftime("%d/%m/%y")
    if isinstance(dt, str):
        m = re.search(r"(\d{4})-(\d{2})-(\d{2})", dt)
        if m:
            return f"{m.group(3)}/{m.group(2)}/{m.group(1)[2:]}"
    return None


_STATUS_KEYS = [
    "serverHold", "clientHold", "clientTransferProhibited", "serverTransferProhibited",
    "pendingTransfer", "clientUpdateProhibited", "serverUpdateProhibited",
    "clientDeleteProhibited", "serverDeleteProhibited", "redemptionPeriod", "pendingDelete",
    "addPeriod", "autoRenewPeriod", "renewPeriod", "transferPeriod",
    "pendingRestore", "pendingCreate", "pendingRenew", "pendingUpdate", "inactive",
]
# khóa dài so khớp trước (autoRenewPeriod trước renewPeriod)
_STATUS_LOOKUP = sorted(((k.lower(), k) for k in _STATUS_KEYS), key=lambda kv: -len(kv[0]))


def _normalize_status(s):
    """Chuẩn hóa 1 status string → key chuẩn (hoặc None)"""
    s = re.sub(r"[\s_\-]", "", str(s).lower())
    for lowered, key in _STATUS_LOOKUP:
        if lowered in s:
            return key
    if s.startswith(("ok", "active")):
        return "ok"
    return None


def _parse_rdap_json(data):
    """RDAP JSON → (status_set, registrar, created, expires)"""
    status_found, registrar, created, expires = set(), None, None, None
    if not isinstance(data, dict):
        return status_found, registrar, created, expires

    for s in data.get("status") or []:
        key = _normalize_status(s)
        if key:
            status_found.add(key)

    for ent in data.get("entities") or []:
        if not isinstance(ent, dict) or "registrar" not in (ent.get("roles") or []):
            continue
        vcard = ent.get("vcardArray") or []
        if len(vcard) > 1:
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    registrar = prop[3]
                    break
        if not registrar:
            registrar = ent.get("handle") or ent.get("name")

    for ev in data.get("events") or []:
        action = str(ev.get("eventAction", "")).lower()
        date_str = ev.get("eventDate")
        if not date_str:
            continue
        if action in ("registration", "registered"):
            created = format_date_short(date_str)
        elif action in ("expiration", "expiry", "expired", "registrar expiration"):
            expires = format_date_short(date_str)
    return status_found, registrar, created, expires


def _parse_generic_json(data):
    """Parser dùng chung cho who-dat / rdap.cloud (JSON tự do + có thể lồng RDAP)."""
    status_found, registrar, created, expires = set(), None, None, None
    if not isinstance(data, dict):
        return status_found, registrar, created, expires

    reg_val = data.get("registrar")
    if isinstance(reg_val, str) and reg_val.strip():
        registrar = reg_val.strip()
    elif isinstance(reg_val, dict):
        registrar = reg_val.get("name") or reg_val.get("organization")

    statuses = data.get("status") or data.get("statuses") or []
    if isinstance(statuses, str):
        statuses = [statuses]
    for s in statuses:
        key = _normalize_status(s)
        if key:
            status_found.add(key)

    for k in ("created", "creationDate", "creation_date", "registered"):
        if data.get(k):
            created = format_date_short(data[k])
            break
    for k in ("expires", "expirationDate", "expiration_date", "expiry"):
        if data.get(k):
            expires = format_date_short(data[k])
            break

    for sub in (data, data.get("rdap")):
        st, reg, cr, exp = _parse_rdap_json(sub)
        status_found |= st
        registrar = registrar or reg
        created = created or cr
        expires = expires or exp
    return status_found, registrar, created, expires


_STATUS_LABELS = {
    "serverHold": ("serverHold", "badge-danger"),
    "clientHold": ("clientHold", "badge-danger"),
    "clientTransferProhibited": ("Khóa Transfer (Client)", "badge-warning"),
    "serverTransferProhibited": ("Khóa Transfer (Server)", "badge-warning"),
    "pendingTransfer": ("Đang chuyển Registrar", "badge-orange"),
    "clientUpdateProhibited": ("Khóa Update", "badge-muted"),
    "serverUpdateProhibited": ("Khóa Update (Server)", "badge-muted"),
    "clientDeleteProhibited": ("Khóa Delete", "badge-muted"),
    "serverDeleteProhibited": ("Khóa Delete (Server)", "badge-muted"),
    "redemptionPeriod": ("Redemption Period", "badge-danger"),
    "pendingDelete": ("Pending Delete", "badge-danger"),
    "pendingRestore": ("Pending Restore", "badge-danger"),
    "autoRenewPeriod": ("Auto-Renew Grace Period", "badge-warning"),
    "renewPeriod": ("Renew Grace Period", "badge-warning"),
    "addPeriod": ("Add Grace Period", "badge-muted"),
    "transferPeriod": ("Transfer Grace Period", "badge-muted"),
    "pendingCreate": ("Pending Create", "badge-muted"),
    "pendingRenew": ("Pending Renew", "badge-muted"),
    "pendingUpdate": ("Pending Update", "badge-muted"),
    "inactive": ("Inactive (chưa có NS)", "badge-warning"),
    "ok": ("Active", "badge-success"),
}
_STATUS_PRIORITY = [
    "serverHold", "clientHold", "pendingTransfer", "redemptionPeriod", "pendingDelete",
    "pendingRestore", "autoRenewPeriod", "renewPeriod", "inactive",
    "clientTransferProhibited", "serverTransferProhibited",
    "clientUpdateProhibited", "serverUpdateProhibited",
    "clientDeleteProhibited", "serverDeleteProhibited",
    "addPeriod", "transferPeriod", "pendingCreate", "pendingRenew", "pendingUpdate", "ok",
]


def format_status_display(status_set):
    """set status → HTML badge, mỗi trạng thái 1 dòng"""
    if not status_set:
        return _badge("badge-success", "Active / Không bị lock")
    badges = []
    for key in _STATUS_PRIORITY:
        if key in status_set:
            text, cls = _STATUS_LABELS[key]
            badges.append(_badge(cls, text))
    return "<br>".join(badges) or _badge("badge-success", "Active / Không bị lock")


# ---------- nguồn tra cứu ----------
def _looks_restricted(resp):
    try:
        data = resp.json()
    except ValueError:
        return False
    desc = data.get("description") or []
    desc_text = " ".join(str(d) for d in desc) if isinstance(desc, list) else str(desc)
    full_text = (desc_text + " " + str(data.get("title", ""))).lower()
    return any(k in full_text for k in (
        "not available for registration", "restricted by registry policy", "registry policy", "prohibited",
    ))


def _fetch_json(url, timeout=(4, 7)):
    try:
        r = requests.get(url, timeout=timeout, headers=HTTP_HEADERS)
        if r.status_code == 200:
            return r.json()
    except (requests.RequestException, ValueError) as e:
        log.info("Nguồn %s lỗi: %s", url.split("/")[2], e)
    return None


_whois_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="whois")


def _whois_lookup(domain, timeout):
    """Trả về ('data', (status, registrar, created, expires)) | ('no_match', None) | ('error', None)"""
    try:
        fut = _whois_pool.submit(whois.whois, domain)
        w = fut.result(timeout=max(1.0, timeout))
    except FuturesTimeout:
        log.info("python-whois timeout: %s", domain)
        return "error", None
    except Exception as e:  # noqa: BLE001
        msg = str(e).lower()
        if e.__class__.__name__ == "PywhoisError" or "no match" in msg or "not found" in msg:
            return "no_match", None
        log.info("python-whois lỗi %s: %s", domain, e)
        return "error", None

    status = set()
    raw_status = getattr(w, "status", None)
    if isinstance(raw_status, str):
        raw_status = [raw_status]
    for s in raw_status or []:
        key = _normalize_status(s)
        if key:
            status.add(key)
    registrar = getattr(w, "registrar", None)
    created = format_date_short(getattr(w, "creation_date", None))
    expires = format_date_short(getattr(w, "expiration_date", None))
    if not registrar and not created:
        # python-whois hay trả domain_name cả khi chưa ĐK → không có registrar/ngày = không có bằng chứng
        return "no_match", None
    return "data", (status, registrar, created, expires)


# ---------- bổ sung: retry HTTP, RDAP chính thức của TLD (IANA bootstrap), DNS ----------
def _http_get(url, timeout=(4, 8), tries=2, **kw):
    """GET có retry khi timeout / 429 / 5xx. Trả về Response hoặc None nếu mọi lần đều lỗi."""
    last = None
    headers = kw.pop("headers", HTTP_HEADERS)
    for i in range(tries):
        try:
            r = requests.get(url, timeout=timeout, headers=headers, **kw)
            if r.status_code in (429, 500, 502, 503, 504) and i < tries - 1:
                time.sleep(0.8 * (i + 1))
                continue
            return r
        except requests.RequestException as e:
            last = e
            if i < tries - 1:
                time.sleep(0.5)
    if last:
        log.info("GET %s lỗi: %s", url.split("/")[2], last)
    return None


_IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_IANA_TTL = 24 * 3600
_bootstrap = {"map": None, "ts": 0.0, "fail_ts": -1e9}
_bootstrap_lock = threading.Lock()


def _rdap_base_for(domain):
    """URL RDAP chính thức của TLD (lấy từ IANA, cache 24h).
    Trả về: URL | "" nếu TLD không có RDAP | None nếu chưa tải được bootstrap."""
    now = time.monotonic()
    with _bootstrap_lock:
        stale = _bootstrap["map"] is None or now - _bootstrap["ts"] > _IANA_TTL
        if stale and now - _bootstrap["fail_ts"] > 60:
            data = _fetch_json(_IANA_BOOTSTRAP_URL, timeout=(4, 8))
            mapping = {}
            try:
                for tlds, urls in (data or {}).get("services", []):
                    https = [u for u in urls if u.startswith("https://")] or urls
                    for t in tlds:
                        mapping[t.lower()] = https[0]
            except (TypeError, ValueError, IndexError):
                mapping = {}
            if mapping:
                _bootstrap.update(map=mapping, ts=now)
            else:
                _bootstrap["fail_ts"] = now
        mapping = _bootstrap["map"]
    if mapping is None:
        return None
    return mapping.get(domain.rsplit(".", 1)[-1].lower(), "")


def _dns_ns_check(domain, timeout=4):
    """Hỏi NS qua DNS-over-HTTPS. Trả về "exists" | "nxdomain" | "nodata" | None (không hỏi được)."""
    for url in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        r = _http_get(url, timeout=(timeout, timeout), tries=1,
                      params={"name": domain, "type": "NS"},
                      headers={**HTTP_HEADERS, "Accept": "application/dns-json"})
        if r is None or r.status_code != 200:
            continue
        try:
            j = r.json()
        except ValueError:
            continue
        if j.get("Status") == 3:
            return "nxdomain"
        if j.get("Status") == 0:
            has_ns = any(a.get("type") == 2 for a in (j.get("Answer") or []))
            return "exists" if has_ns else "nodata"
    return None


def _rdap_event_date(data, actions):
    """Ngày (date) mới nhất của sự kiện RDAP có eventAction thuộc `actions`, hoặc None."""
    best = None
    for ev in (data.get("events") or []) if isinstance(data, dict) else []:
        if str(ev.get("eventAction", "")).lower() in actions:
            m = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(ev.get("eventDate", "")))
            if m:
                try:
                    d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                except ValueError:
                    continue
                best = d if best is None or d > best else best
    return best


def _unregistered_info():
    ok = _badge("badge-success", "Chưa đăng ký")
    return {"state": "unregistered", "status_html": ok, "registrar": ok, "created": None, "expires": None}


def get_domain_info(domain):
    """
    Trả về dict: state ∈ {registered, unregistered, restricted, unknown}, status_html, registrar, created, expires.

    - registered   : có registrar HOẶC ngày đăng ký (bằng chứng chắc chắn)
    - unregistered : RDAP 404 / nguồn trả rỗng VÀ whois xác nhận "no match" (hoặc RDAP 404 + DNS NXDOMAIN)
    - restricted   : RDAP 404 kèm nội dung Registry Policy
    - unknown      : mọi nguồn lỗi / không đủ bằng chứng → KHÔNG được coi là "chưa đăng ký"
    """
    deadline = time.monotonic() + LOOKUP_BUDGET_SEC
    remaining = lambda: deadline - time.monotonic()  # noqa: E731

    status, registrar, created, expires = set(), None, None, None
    restricted = rdap_404 = empty_ok = False
    last_transfer = None

    def merge(parsed):
        nonlocal status, registrar, created, expires
        st, reg, cr, exp = parsed
        status |= st
        registrar = registrar or reg
        created = created or cr
        expires = expires or exp

    # ---- 1. RDAP: server chính thức của TLD (IANA) → fallback rdap.org ----
    base = _rdap_base_for(domain)
    no_rdap_tld = base == ""
    rdap_urls = []
    if base:
        rdap_urls.append(base.rstrip("/") + "/domain/" + domain)
    if not no_rdap_tld:
        rdap_urls.append(f"https://rdap.org/domain/{domain}")
    for url in rdap_urls:
        if remaining() <= 2:
            break
        r = _http_get(url, timeout=(4, min(8, max(2, remaining()))))
        if r is None:
            continue
        if r.status_code == 200:
            try:
                rdap_json = r.json()
                merge(_parse_rdap_json(rdap_json))
                last_transfer = _rdap_event_date(rdap_json, ("transfer",)) or last_transfer
            except ValueError:
                continue
            break
        if r.status_code == 404:
            rdap_404 = True
            restricted = _looks_restricted(r)
            break
        log.info("RDAP %s %s → HTTP %s", url.split("/")[2], domain, r.status_code)

    def need_more():
        return not restricted and not (registrar or created)

    # ---- 1b. DNS (nhanh) – bằng chứng phụ ----
    dns = _dns_ns_check(domain) if need_more() and remaining() > 3 else None

    # ---- 2. who-dat / rdap.cloud (chỉ khi RDAP không cho kết quả & không phải 404) ----
    if need_more() and not rdap_404:
        for url in (f"https://who-dat.as93.net/{domain}", f"https://rdap.cloud/api/v1/{domain}"):
            if remaining() <= 3:
                break
            data = _fetch_json(url, timeout=(4, min(7, remaining())))
            if data is not None:
                merge(_parse_generic_json(data))
                if need_more():
                    empty_ok = True
                else:
                    break

    # ---- 3. python-whois (xác nhận cuối) ----
    whois_no_match = False
    if need_more() and remaining() > 1:
        outcome, payload = _whois_lookup(domain, remaining())
        if outcome == "data":
            merge(payload)
        elif outcome == "no_match":
            whois_no_match = True

    # ---- Kết luận ----
    if restricted:
        return {
            "state": "restricted",
            "status_html": _badge("badge-danger", "Không thể đăng ký") + "<br>"
                           + _badge("badge-warning", "Restricted by Registry Policy"),
            "registrar": "Registry Policy", "created": None, "expires": None,
        }
    if registrar or created:
        reg_text = html.escape(str(registrar).strip()) if registrar else "Không xác định"
        return {
            "state": "registered",
            "status_html": format_status_display(status),
            "registrar": reg_text, "created": created, "expires": expires,
            "status_keys": sorted(status), "transferred": last_transfer,
        }
    # Có NS đang chạy = chắc chắn đã có chủ (dù không lấy được registrar/ngày)
    if dns == "exists":
        return {
            "state": "registered",
            "status_html": format_status_display(status),
            "registrar": "Không xác định (có DNS)", "created": None, "expires": None,
            "status_keys": sorted(status), "transferred": last_transfer,
        }
    # Chưa đăng ký: cần 1 nguồn "không có" + 1 nguồn xác nhận.
    # NXDOMAIN một mình KHÔNG đủ (domain bị clientHold cũng NXDOMAIN) → chỉ dùng kèm RDAP 404 chính thức.
    if whois_no_match and (rdap_404 or empty_ok or no_rdap_tld):
        return _unregistered_info()
    if rdap_404 and dns == "nxdomain":
        return _unregistered_info()
    return {
        "state": "unknown",
        "status_html": _badge("badge-warning", "Không tra cứu được"),
        "registrar": "Không xác định", "created": None, "expires": None,
    }


# ==========================================
# 2. CLOUDFLARE
# ==========================================
_cf_lock = threading.Lock()
_cf_last_call = 0.0
CF_ZONES_URL = "https://api.cloudflare.com/client/v4/zones"


def _cf_throttle():
    """Giãn cách các lần gọi CF giữa mọi thread để tránh rate limit."""
    global _cf_last_call
    with _cf_lock:
        wait = CF_MIN_INTERVAL - (time.monotonic() - _cf_last_call)
        if wait > 0:
            time.sleep(wait)
        _cf_last_call = time.monotonic()


def _cf_delete_zone(zone_id, headers):
    """Xóa zone tạm, thử lại 3 lần. Trả True nếu đã xóa (hoặc không còn tồn tại)."""
    for attempt in range(3):
        try:
            _cf_throttle()
            r = requests.delete(f"{CF_ZONES_URL}/{zone_id}", headers=headers, timeout=8)
            if r.status_code in (200, 404):
                return True
            log.warning("Xóa zone %s thất bại: HTTP %s", zone_id, r.status_code)
        except requests.RequestException as e:
            log.warning("Xóa zone %s lỗi: %s", zone_id, e)
        time.sleep(1 + attempt)
    log.error("KHÔNG xóa được zone tạm %s — hãy dọn thủ công trong dashboard Cloudflare.", zone_id)
    return False


def _cf_result(html_, code=None, blocked=False, unregistered=False, failed=False):
    return {"html": html_, "code": code, "blocked": blocked, "unregistered": unregistered, "failed": failed}


def check_cf_eligibility(domain):
    """Thử add domain vào CF (rồi xóa ngay) để biết có bị Banned không. Trả về dict kết quả."""
    if not CF_API_TOKEN or not CF_ACCOUNT_ID:
        return _cf_result(_badge("badge-muted", "Thiếu API CF"))

    headers = {"Authorization": f"Bearer {CF_API_TOKEN}", "Content-Type": "application/json"}
    payload = {"name": domain, "account": {"id": CF_ACCOUNT_ID}, "type": "full"}
    try:
        _cf_throttle()
        r = requests.post(CF_ZONES_URL, headers=headers, json=payload, timeout=(5, 10))
    except requests.RequestException as e:
        log.warning("CF POST lỗi %s: %s", domain, e)
        return _cf_result(_badge("badge-danger", "Lỗi Call API CF"), failed=True)

    if r.status_code == 429 or r.status_code >= 500:
        log.warning("CF HTTP %s cho %s", r.status_code, domain)
        return _cf_result(_badge("badge-warning", "CF quá tải / rate limit"), failed=True)
    try:
        resp = r.json()
    except ValueError:
        return _cf_result(_badge("badge-muted", "Lỗi CF: phản hồi không hợp lệ"), failed=True)

    if r.status_code == 200 and resp.get("success"):
        zone_id = (resp.get("result") or {}).get("id")
        html_ = _badge("badge-success", "Sạch")
        if zone_id and not _cf_delete_zone(zone_id, headers):
            html_ += "<br>" + _badge("badge-warning", "Zone tạm chưa xóa")
        return _cf_result(html_)

    errors = resp.get("errors") or []
    code = errors[0].get("code") if errors else None
    if code == 1049:
        return _cf_result(_badge("badge-info", "Sạch (Chưa ĐK)"), code, unregistered=True)
    if code == 1097:
        return _cf_result(_badge("badge-danger", "BANNED"), code, blocked=True)
    if code == 1095:
        return _cf_result(_badge("badge-danger", "Bị CF Chặn Add"), code, blocked=True)
    if code == 1116:
        return _cf_result(_badge("badge-warning", "Đuôi TLD bị CF cấm"), code, blocked=True)
    if code == 1061:
        return _cf_result(_badge("badge-success", "Sạch (Đã nằm trong CF khác)"), code)
    if code is not None:
        log.info("CF trả mã lạ %s cho %s", code, domain)
        return _cf_result(_badge("badge-muted", f"Lỗi CF: {code}"), code)
    return _cf_result(_badge("badge-muted", "Không rõ trạng thái"))


# ==========================================
# 2b. KIỂM TRA ĐỦ ĐIỀU KIỆN TRANSFER
# ==========================================
TRANSFER_MIN_DAYS = _int_env("TRANSFER_MIN_DAYS", 60)

_TRANSFER_BLOCKERS = {
    "serverTransferProhibited": "Registry chặn Transfer (serverTransferProhibited)",
    "pendingTransfer": "Domain đang trong quá trình transfer (pendingTransfer)",
    "redemptionPeriod": "Domain đang ở Redemption Period",
    "pendingDelete": "Domain đang Pending Delete",
    "pendingRestore": "Domain đang Pending Restore",
    "serverHold": "Domain bị serverHold",
}


CLIENT_LOCK_NOTE = "clientTransferProhibited - liên hệ IT để mở khóa domain"


def _parse_short_date(s):
    """'DD/MM/YY' → date (YY ≤ năm hiện tại+1 → 20YY, ngược lại 19YY)"""
    m = re.fullmatch(r"(\d{2})/(\d{2})/(\d{2})", s or "")
    if not m:
        return None
    d, mo, yy = (int(x) for x in m.groups())
    year = 2000 + yy if yy <= (datetime.utcnow().year % 100) + 1 else 1900 + yy
    try:
        return date(year, mo, d)
    except ValueError:
        return None


def check_transfer_eligibility(domain):
    """Đủ điều kiện transfer = đã đăng ký > TRANSFER_MIN_DAYS ngày (và lần transfer gần nhất nếu có)
    + không bị chặn transfer. Dữ liệu từ WHOIS/RDAP công khai."""
    info = get_domain_info(domain)
    state = info["state"]
    out = {
        "domain": domain, "eligible": False, "failed": False, "age_days": None, "reasons": [],
        "registrar": info["registrar"], "status": info["status_html"],
        "created": info["created"], "expires": info["expires"], "result_html": "",
    }

    def done(badge_cls, text, reasons=(), ok_note=""):
        out["reasons"] = list(reasons)
        parts = [_badge(badge_cls, text)]
        parts += [f"<div class='buy-reason'>⛔ {html.escape(r)}</div>" for r in reasons]
        if ok_note:
            parts.append(f"<div class='buy-reason ok'>{html.escape(ok_note)}</div>")
        out["result_html"] = "".join(parts)
        return out

    if state == "unknown":
        out["failed"] = True
        return done("badge-warning", "CHƯA XÁC ĐỊNH", ["Không tra cứu được WHOIS/RDAP — bấm Retry lỗi"])
    if state == "unregistered":
        return done("badge-muted", "CHƯA ĐĂNG KÝ", ["Domain chưa đăng ký — không có gì để transfer"])
    if state == "restricted":
        return done("badge-danger", "KHÔNG THỂ TRANSFER", ["Domain bị Registry Policy cấm đăng ký"])

    today = datetime.utcnow().date()
    reasons = []
    created = _parse_short_date(info["created"])
    if created:
        age = (today - created).days
        out["age_days"] = age
        if age <= TRANSFER_MIN_DAYS:
            reasons.append(f"Mới đăng ký {age} ngày — cần hơn {TRANSFER_MIN_DAYS} ngày "
                           f"(còn {TRANSFER_MIN_DAYS + 1 - age} ngày nữa)")
    transferred = info.get("transferred")
    if transferred:
        since = (today - transferred).days
        if since <= TRANSFER_MIN_DAYS:
            reasons.append(f"Vừa transfer {since} ngày trước — cần hơn {TRANSFER_MIN_DAYS} ngày kể từ lần transfer gần nhất")
    keys = set(info.get("status_keys") or [])
    client_lock = "clientTransferProhibited" in keys          # khóa ở registrar → chỉ cần IT mở khóa
    for key, text in _TRANSFER_BLOCKERS.items():
        if key in keys:
            reasons.append(text)

    if reasons:
        if client_lock:
            reasons.append(CLIENT_LOCK_NOTE)
        return done("badge-danger", "CHƯA ĐỦ ĐIỀU KIỆN", reasons)
    if not created:
        notes = ["Không lấy được ngày đăng ký nên chưa kiểm tra được mốc 60 ngày "
                 + ("(không phát hiện khóa transfer)" if not client_lock else "")]
        if client_lock:
            notes.append(CLIENT_LOCK_NOTE)
        return done("badge-warning", "CHƯA XÁC ĐỊNH", notes)
    if client_lock:
        out["eligible"] = True
        out["needs_unlock"] = True
        out["reasons"] = [CLIENT_LOCK_NOTE]
        out["result_html"] = (
            _badge("badge-warning", "Có thể chuyển")
            + f"<div class='buy-reason'>⚠ {html.escape(CLIENT_LOCK_NOTE)}</div>"
            + f"<div class='buy-reason ok'>✓ Đã đăng ký {out['age_days']} ngày</div>")
        return out
    out["eligible"] = True
    return done("badge-success", "ĐỦ ĐIỀU KIỆN",
                ok_note=f"✓ Đã đăng ký {out['age_days']} ngày · không bị chặn transfer")


# ==========================================
# 2c. GIÁ DOMAIN MUA MỚI (1 NĂM) TỪ GODADDY API v3
# ==========================================
GD_CHECK_URL = "https://api.godaddy.com/v3/domains/check-availability"
_gd_cache = {}
_gd_cache_lock = threading.Lock()

# ---- Trạng thái giới hạn tốc độ theo TỪNG token (token hệ thống và mỗi token cá nhân tính riêng) ----
_gd_tok_state = {}               # sha256(token)[:16] -> {"lock", "last", "block"}
_gd_tok_state_lock = threading.Lock()


def _gd_tok_key(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _gd_state_for(token):
    key = _gd_tok_key(token)
    with _gd_tok_state_lock:
        st = _gd_tok_state.get(key)
        if st is None:
            if len(_gd_tok_state) > 2000:
                _gd_tok_state.clear()
            st = _gd_tok_state[key] = {"lock": threading.Lock(), "last": 0.0, "block": 0.0}
        return st


def _gd_throttle(st):
    """Giãn cách các lần gọi GoDaddy của CÙNG 1 token giữa mọi thread (giới hạn 60 req/phút/token)."""
    with st["lock"]:
        wait = GODADDY_MIN_INTERVAL - (time.monotonic() - st["last"])
        if wait > 0:
            time.sleep(wait)
        st["last"] = time.monotonic()


# ---- Token API GoDaddy: hệ thống (admin xem/sửa trên giao diện) + cá nhân (lưu theo tài khoản) ----
_GD_SYS_ID = "gd_system_token"            # app_settings: token hệ thống do admin đặt (ghi đè biến môi trường)
_GD_USER_PREFIX = "gd_user:"              # app_settings: lựa chọn token của từng tài khoản (mọi nguồn: env hoặc MongoDB)
_GD_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{16,2000}$")
GD_TOKEN_TTL = 10
_gd_sys_cache = {"ts": -1e9, "val": ""}
_gd_pref_cache = {}                       # username -> (ts, mode, token)
_gd_pref_lock = threading.Lock()


def _gd_clean_token(raw):
    """Chuẩn hóa token người dùng dán vào: bỏ khoảng trắng, dấu nháy, tiền tố 'Bearer '.
    Trả về (token, lỗi)."""
    t = str(raw or "").strip().strip("'\"`").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    if not t:
        return "", "Chưa nhập token"
    if ":" in t:
        return "", ("Đây là cặp Key:Secret kiểu cũ — API mới cần Personal Access Token "
                    "(tạo ở developer.godaddy.com/personal-access-token)")
    if not _GD_TOKEN_RE.match(t):
        return "", "Token không hợp lệ (16–2000 ký tự, không chứa khoảng trắng hay ký tự lạ)"
    return t, None


def _gd_user_id(username):
    return _GD_USER_PREFIX + (username or "").lower()


def _gd_mask(token):
    return ("•••• " + token[-4:]) if token else ""


def get_gd_system_token(force=False):
    """Token hệ thống: giá trị admin lưu trong MongoDB nếu có, không thì biến môi trường GODADDY_PAT.
    Trả về (token, nguồn) — nguồn: 'db' | 'env' | 'none'."""
    now = time.monotonic()
    with _gd_pref_lock:
        if not force and now - _gd_sys_cache["ts"] < GD_TOKEN_TTL:
            val = _gd_sys_cache["val"]
            return (val, "db") if val else ((GODADDY_PAT, "env") if GODADDY_PAT else ("", "none"))
    val = ""
    db = get_db()
    if db is not None:
        try:
            doc = db.app_settings.find_one({"_id": _GD_SYS_ID}) or {}
            val = str(doc.get("token") or "").strip()
        except PyMongoError as e:
            log.error("Lỗi đọc token GoDaddy hệ thống từ MongoDB: %s", e)
            with _gd_pref_lock:                     # lỗi DB: giữ giá trị cache cũ
                val = _gd_sys_cache["val"]
    with _gd_pref_lock:
        _gd_sys_cache.update(ts=now, val=val)
    return (val, "db") if val else ((GODADDY_PAT, "env") if GODADDY_PAT else ("", "none"))


def get_gd_user_pref(username, force=False):
    """Lựa chọn token của 1 tài khoản → (mode, token). mode: 'system' | 'personal'."""
    now = time.monotonic()
    key = (username or "").lower()
    with _gd_pref_lock:
        hit = _gd_pref_cache.get(key)
        if hit and not force and now - hit[0] < GD_TOKEN_TTL:
            return hit[1], hit[2]
    mode, token = "system", ""
    db = get_db()
    if db is not None:
        try:
            doc = db.app_settings.find_one({"_id": _gd_user_id(username)})
            if doc is None:       # bản cũ từng lưu thẳng vào users → vẫn đọc được
                doc = db.users.find_one({"username_lower": key}, {"gd_mode": 1, "gd_token": 1}) or {}
            token = str(doc.get("gd_token") or "").strip()
            mode = "personal" if (doc.get("gd_mode") == "personal" and token) else "system"
        except PyMongoError as e:
            log.error("Lỗi đọc token GoDaddy cá nhân của %s: %s", username, e)
    with _gd_pref_lock:
        if len(_gd_pref_cache) > 5000:
            _gd_pref_cache.clear()
        _gd_pref_cache[key] = (now, mode, token)
    return mode, token


def _invalidate_gd_token_cache():
    with _gd_pref_lock:
        _gd_sys_cache["ts"] = -1e9
        _gd_pref_cache.clear()


def resolve_gd_token(username):
    """Token dùng cho 1 request của tài khoản → (token, mode). Admin luôn dùng token hệ thống.
    Mặc định (chưa chọn gì) = token hệ thống."""
    if username and username != ADMIN_USERNAME:
        mode, token = get_gd_user_pref(username)
        if mode == "personal" and token:
            return token, "personal"
    return get_gd_system_token()[0], "system"


def gd_test_token(token):
    """Gọi thử GoDaddy bằng token để báo lỗi sớm khi lưu → (verdict, thông báo).
    verdict: 'ok' (dùng được) | 'invalid' (sai / thiếu quyền → không lưu) | 'unknown' (chưa xác minh được → vẫn lưu)."""
    st = _gd_state_for(token)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
               "User-Agent": HTTP_HEADERS["User-Agent"]}
    try:
        _gd_throttle(st)
        r = requests.get(GD_CHECK_URL, headers=headers, params={"domain": "example.com"}, timeout=(5, 12))
    except requests.RequestException:
        return "unknown", "Chưa kiểm tra thử được với GoDaddy (lỗi mạng) — token vẫn được lưu"
    if r.status_code == 200:
        return "ok", "Token hoạt động"
    if r.status_code == 401:
        return "invalid", "GoDaddy báo token sai, đã hết hạn hoặc bị thu hồi — hãy tạo token mới"
    if r.status_code == 403:
        return "invalid", "Token thiếu quyền domains.domain:read (hoặc tài khoản chưa đủ điều kiện dùng API)"
    if r.status_code == 429:
        return "ok", "Token hợp lệ (đang bị giới hạn tốc độ tạm thời)"
    return "unknown", f"GoDaddy trả HTTP {r.status_code} — chưa xác minh được, token vẫn được lưu"


def _gd_result(state, html_, failed=False, **extra):
    out = {"state": state, "failed": failed, "result_html": html_,
           "price_usd": "", "price_vat": "", "price_vnd": ""}
    out.update(extra)
    return out


def _fmt_usd(amount):
    return "$" + format(amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP), ",.2f")


def _fmt_vnd(amount):
    return format(int(amount.quantize(Decimal("1"), rounding=ROUND_HALF_UP)), ",").replace(",", ".") + " ₫"


def _gd_pick_one_year(prices):
    """Lấy mục giá đăng ký 1 năm (period = 1, term = YEAR) trong prices[]."""
    for p in prices or []:
        try:
            if int(p.get("period")) == 1 and str(p.get("term", "YEAR")).upper() == "YEAR":
                return p
        except (TypeError, ValueError, AttributeError):
            continue
    return None


def _gd_build_price(data):
    """JSON check-availability → kết quả hiển thị. Giá API tính theo cent."""
    domain_note = ""
    inventory = str(data.get("inventory") or "")
    if inventory and inventory.upper() != "REGISTRY":
        domain_note = "<div class='buy-reason'>Nguồn: " + html.escape(inventory) + " (có thể là domain premium)</div>"

    if not data.get("available"):
        return _gd_result("unavailable", _badge("badge-muted", "KHÔNG KHẢ DỤNG") +
                          "<div class='buy-reason'>GoDaddy báo domain không đăng ký mới được</div>")

    one = _gd_pick_one_year(data.get("prices"))
    price = (one or {}).get("price") or {}
    try:
        cents = Decimal(str(price.get("value")))
    except Exception:  # noqa: BLE001
        cents = None
    if one is None or cents is None:
        return _gd_result("noprice", _badge("badge-warning", "KHÔNG CÓ GIÁ 1 NĂM") + domain_note)

    cur = str(price.get("currencyCode") or "USD").upper()
    base = cents / Decimal(100)
    with_vat = base * (Decimal(1) + Decimal(str(GD_VAT_RATE)))
    if cur != "USD":      # chỉ quy đổi tỷ giá khi giá gốc là USD
        return _gd_result("ok", _badge("badge-success", "CÓ GIÁ") + domain_note +
                          "<div class='buy-reason'>Đơn vị " + html.escape(cur) + " — chưa quy đổi VNĐ</div>",
                          price_usd=f"{base:.2f} {cur}", price_vat=f"{with_vat:.2f} {cur}")
    vnd = with_vat * Decimal(str(GD_USD_VND))
    return _gd_result("ok", _badge("badge-success", "CÓ GIÁ") + domain_note,
                      price_usd=_fmt_usd(base), price_vat=_fmt_usd(with_vat), price_vnd=_fmt_vnd(vnd))


# ---------- Giá cố định theo đuôi (admin set) — giá VNĐ đã gồm VAT + phí, không gọi API GoDaddy ----------
_GD_FIXED_ID = "gd_fixed_prices"
GD_FIXED_TTL = 10
GD_FIXED_MAX = 500
GD_FIXED_MAX_VND = 10 ** 10
_gd_fixed_cache = {"ts": -1e9, "val": {}}
_gd_fixed_lock = threading.Lock()
_FIXED_LINE_RE = re.compile(r"^(\S+?)\s*[,;\s]\s*(\S.*)$")
_FIXED_PRICE_RE = re.compile(r"^(?:\d+|\d{1,3}(?:[.,]\d{3})+)$")


def parse_fixed_price(raw):
    """'200.000' / '200,000' / '200000' / '1.200.000 đ' → 200000 ; sai định dạng → None."""
    t = re.sub(r"(?i)(vn[dđ]|đ|₫)\s*$", "", str(raw).strip()).replace(" ", "")
    if not _FIXED_PRICE_RE.match(t):
        return None
    n = int(re.sub(r"\D", "", t))
    return n if 0 < n < GD_FIXED_MAX_VND else None


def fmt_fixed_price(n):
    return format(int(n), ",").replace(",", ".")


def parse_fixed_price_text(text):
    """Mỗi dòng 'đuôi,giá' → ({'.com.co': 200000}, [lỗi...]). Dòng trống / bắt đầu bằng # bị bỏ qua."""
    items, errors = {}, []
    for no, line in enumerate(str(text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _FIXED_LINE_RE.match(line)
        if not m:
            errors.append(f"Dòng {no}: cần dạng  .đuôi,giá  (vd .com.co,200.000)")
            continue
        suffix = normalize_suffix(m.group(1))
        if not suffix or suffix.startswith("*"):
            errors.append(f"Dòng {no}: đuôi \"{m.group(1)}\" không hợp lệ")
            continue
        price = parse_fixed_price(m.group(2))
        if price is None:
            errors.append(f"Dòng {no}: giá \"{m.group(2)}\" không hợp lệ (chỉ nhập số, vd 200.000 hoặc 200,000)")
            continue
        items[suffix] = price            # trùng đuôi → dòng sau ghi đè dòng trước
    if len(items) > GD_FIXED_MAX:
        errors.append(f"Tối đa {GD_FIXED_MAX} đuôi")
    return items, errors


def fixed_prices_to_text(items):
    return "\n".join(f"{k},{fmt_fixed_price(v)}" for k, v in sorted(items.items()))


def _invalidate_gd_fixed():
    with _gd_fixed_lock:
        _gd_fixed_cache["ts"] = -1e9


def get_gd_fixed_prices(force=False):
    """→ {'.com.co': 200000, ...} — cache 10s; MongoDB lỗi thì dùng bản cache cũ."""
    now = time.monotonic()
    with _gd_fixed_lock:
        if not force and now - _gd_fixed_cache["ts"] < GD_FIXED_TTL:
            return dict(_gd_fixed_cache["val"])
        db = get_db()
        if db is None:
            _gd_fixed_cache["ts"] = now - GD_FIXED_TTL + 3
            return dict(_gd_fixed_cache["val"])
        try:
            doc = db.app_settings.find_one({"_id": _GD_FIXED_ID}) or {}
            val = {}
            for it in doc.get("items") or []:
                sfx, pr = normalize_suffix(it.get("suffix", "")), it.get("price")
                if sfx and not sfx.startswith("*") and isinstance(pr, int) and pr > 0:
                    val[sfx] = pr
            _gd_fixed_cache.update(ts=now, val=val)
        except PyMongoError as e:
            log.error("Lỗi đọc giá cố định GoDaddy từ MongoDB: %s", e)
            _gd_fixed_cache["ts"] = now - GD_FIXED_TTL + 3
        return dict(_gd_fixed_cache["val"])


def gd_fixed_price_for(domain):
    """Giá cố định (VNĐ) của domain nếu đuôi của nó được admin set; đuôi dài nhất thắng
    (abc.com.co → ưu tiên '.com.co' trước '.co'). Không có → None."""
    fixed = get_gd_fixed_prices()
    if not fixed:
        return None
    labels = domain.lower().strip().rstrip(".").split(".")
    for i in range(1, len(labels)):
        price = fixed.get("." + ".".join(labels[i:]))
        if price is not None:
            return price
    return None


def check_godaddy_price(domain, token=None, token_mode="system"):
    """Gọi GoDaddy để xác nhận domain còn đăng ký được; nếu đuôi có giá cố định (admin set)
    thì thay giá bằng giá cố định. Domain không khả dụng / lỗi API / premium → giữ nguyên kết quả GoDaddy.
    Kết quả GoDaddy được cache thô, giá cố định áp lúc trả về nên admin sửa là có hiệu lực ngay."""
    if token is None:
        token = get_gd_system_token()[0]
    out = _check_godaddy_price_raw(domain, token, token_mode)
    if out.get("state") in ("ok", "noprice") and not out.get("failed") and not out.get("premium"):
        fixed = gd_fixed_price_for(domain)
        if fixed is not None:
            return _gd_result("ok", _badge("badge-success", "CÓ GIÁ"), price_vnd=fmt_fixed_price(fixed) + " ₫")
    return out


def _check_godaddy_price_raw(domain, token, token_mode="system"):
    """Giá đăng ký mới 1 năm trên GoDaddy (API v3, chỉ đọc) + VAT + quy đổi VNĐ.
    token = token hệ thống hoặc token cá nhân của người dùng; giới hạn tốc độ tính riêng từng token."""
    personal = token_mode == "personal"
    if not token:
        return _gd_result("nokey", _badge("badge-muted", "Thiếu API GoDaddy"), failed=True)
    st = _gd_state_for(token)

    now = time.monotonic()
    with _gd_cache_lock:
        hit = _gd_cache.get(domain)
        if hit and hit[0] > now:
            return dict(hit[1])
    if st["block"] > now:
        return _gd_result("ratelimit", _badge("badge-warning", "GoDaddy giới hạn tốc độ — thử lại sau"), failed=True)

    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
               "User-Agent": HTTP_HEADERS["User-Agent"]}
    try:
        _gd_throttle(st)
        r = requests.get(GD_CHECK_URL, headers=headers, params={"domain": domain}, timeout=(5, 12))
    except requests.RequestException as e:
        log.warning("GoDaddy lỗi %s: %s", domain, type(e).__name__)
        return _gd_result("error", _badge("badge-danger", "Lỗi gọi API GoDaddy"), failed=True)

    if r.status_code == 429:
        try:
            wait = min(max(int(r.headers.get("Retry-After", "30")), 1), 120)
        except ValueError:
            wait = 30
        st["block"] = time.monotonic() + wait
        log.warning("GoDaddy 429 (%s) — tạm dừng %ss", token_mode, wait)
        return _gd_result("ratelimit", _badge("badge-warning", "GoDaddy giới hạn tốc độ — thử lại sau"), failed=True)
    if r.status_code == 401:
        log.error("GoDaddy 401: token %s sai hoặc đã hết hạn / bị thu hồi", token_mode)
        return _gd_result("auth", _badge("badge-danger", "Token cá nhân không hợp lệ" if personal
                                         else "Token GoDaddy không hợp lệ"), failed=True)
    if r.status_code == 403:
        log.error("GoDaddy 403 (%s): token thiếu scope domains.domain:read hoặc tài khoản chưa đủ điều kiện", token_mode)
        return _gd_result("auth", _badge("badge-danger", "Token thiếu quyền / tài khoản chưa đủ điều kiện"), failed=True)
    if r.status_code == 400:
        return _gd_result("invalid", _badge("badge-muted", "GoDaddy từ chối domain này"))
    if r.status_code >= 500:
        return _gd_result("error", _badge("badge-warning", "GoDaddy quá tải — thử lại"), failed=True)
    if r.status_code != 200:
        log.warning("GoDaddy HTTP %s cho %s", r.status_code, domain)
        return _gd_result("error", _badge("badge-danger", f"Lỗi GoDaddy HTTP {r.status_code}"), failed=True)
    try:
        data = r.json()
    except ValueError:
        return _gd_result("error", _badge("badge-muted", "GoDaddy trả phản hồi không hợp lệ"), failed=True)

    data = data if isinstance(data, dict) else {}
    out = _gd_build_price(data)
    inv = str(data.get("inventory") or "")
    out["premium"] = bool(inv) and inv.upper() != "REGISTRY"     # domain premium → không áp giá cố định
    if not out["failed"]:
        with _gd_cache_lock:
            if len(_gd_cache) > 5000:
                _gd_cache.clear()
            _gd_cache[domain] = (time.monotonic() + GD_CACHE_TTL, dict(out))
    return out


# ==========================================
# 3. GIAO DIỆN WEB
# ==========================================
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Domain Buy Checker — Ares</title>
    <link rel="icon" type="image/png" href="https://cdn-icons-png.flaticon.com/512/15435/15435750.png">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0b0f19;
            --bg-card: #111827;
            --bg-elevated: #1a2234;
            --border: #1e293b;
            --border-light: #334155;
            --text: #e2e8f0;
            --text-muted: #94a3b8;
            --text-dim: #64748b;
            --primary: #3b82f6;
            --primary-hover: #2563eb;
            --success: #22c55e;
            --danger: #ef4444;
            --warning: #f59e0b;
            --orange: #f97316;
            --info: #06b6d4;
            --accent: #8b5cf6;
            --radius: 12px;
            --radius-sm: 8px;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', system-ui, sans-serif;
            background: var(--bg);
            color: var(--text);
            min-height: 100vh;
            line-height: 1.5;
            background-image:
                radial-gradient(ellipse 80% 50% at 50% -20%, rgba(59, 130, 246, 0.15), transparent),
                radial-gradient(ellipse 60% 40% at 100% 100%, rgba(139, 92, 246, 0.08), transparent);
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 32px 24px 60px;
        }
        .header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 28px;
            flex-wrap: wrap;
            gap: 16px;
        }
        .logo {
            display: flex;
            align-items: center;
            gap: 14px;
        }
        .logo-icon {
            width: 44px;
            height: 44px;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 22px;
            box-shadow: 0 0 24px rgba(59, 130, 246, 0.35);
        }
        .logo h1 {
            font-size: 1.5rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            background: linear-gradient(90deg, #e2e8f0, #94a3b8);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .logo p {
            font-size: 0.8rem;
            color: var(--text-dim);
            margin-top: 2px;
        }
        .card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 24px;
            margin-bottom: 16px;
            box-shadow: 0 4px 24px rgba(0,0,0,0.25);
        }
        textarea {
            width: 100%;
            height: 130px;
            padding: 14px 16px;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            color: var(--text);
            font-family: 'JetBrains Mono', monospace;
            font-size: 13.5px;
            resize: vertical;
            transition: border-color 0.2s, box-shadow 0.2s;
        }
        textarea:focus {
            outline: none;
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.2);
        }
        textarea::placeholder { color: var(--text-dim); }
        .action-bar {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 16px;
            align-items: center;
        }
        button {
            border: none;
            padding: 10px 18px;
            font-size: 14px;
            font-weight: 600;
            border-radius: var(--radius-sm);
            cursor: pointer;
            transition: all 0.2s;
            font-family: inherit;
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }
        .btn-primary {
            background: linear-gradient(135deg, #3b82f6, #2563eb);
            color: white;
            box-shadow: 0 2px 12px rgba(59, 130, 246, 0.35);
        }
        .btn-primary:hover:not(:disabled) {
            transform: translateY(-1px);
            box-shadow: 0 4px 16px rgba(59, 130, 246, 0.45);
        }
        .btn-secondary {
            background: var(--bg-elevated);
            color: var(--text);
            border: 1px solid var(--border-light);
        }
        .btn-secondary:hover { background: #243044; }
        .btn-warning {
            background: linear-gradient(135deg, #f59e0b, #d97706);
            color: #111;
        }
        .btn-warning:hover:not(:disabled) { transform: translateY(-1px); }
        button:disabled {
            opacity: 0.45;
            cursor: not-allowed;
            transform: none !important;
            box-shadow: none !important;
        }
        .delay-box {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-left: auto;
            font-size: 13px;
            color: var(--text-muted);
        }
        .delay-box input {
            width: 80px;
            padding: 8px 10px;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            color: var(--text);
            font-size: 13px;
            font-family: 'JetBrains Mono', monospace;
        }
        .delay-box input:focus {
            outline: none;
            border-color: var(--primary);
        }
        .progress {
            margin-top: 14px;
            font-size: 13.5px;
            color: var(--text-muted);
            font-weight: 500;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .progress-dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--primary);
            animation: pulse 1.4s ease infinite;
        }
        @keyframes pulse {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.4; transform: scale(0.85); }
        }
        /* Legend */
        .legend {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 16px 20px;
            margin-bottom: 16px;
            display: none;
        }
        .legend.show { display: block; }
        .legend-title {
            font-size: 11px;
            font-weight: 600;
            color: var(--text-dim);
            text-transform: uppercase;
            letter-spacing: 0.07em;
            margin-bottom: 12px;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .legend-groups {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 16px 28px;
        }
        .legend-group { display: none; }
        .legend-group.show { display: block; }
        .legend-group-title {
            font-size: 12px;
            font-weight: 600;
            color: var(--text-muted);
            margin-bottom: 8px;
            padding-bottom: 4px;
            border-bottom: 1px solid var(--border);
        }
        .legend-rows {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }
        .legend-row {
            display: none;
            align-items: center;
            gap: 10px;
            font-size: 12.5px;
            color: var(--text-muted);
            line-height: 1.35;
        }
        .legend-row.show { display: flex; }
        .legend-row .badge {
            flex-shrink: 0;
            min-width: 148px;
            text-align: center;
        }
        @media (max-width: 780px) {
            .legend-groups { grid-template-columns: 1fr; }
            .legend-row .badge { min-width: 130px; }
        }
        /* Badges */
        .badge {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 11.5px;
            font-weight: 600;
            letter-spacing: 0.01em;
            white-space: nowrap;
        }
        .badge-success { background: rgba(34, 197, 94, 0.15); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.25); }
        .badge-danger  { background: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.25); }
        .badge-warning { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.25); }
        .badge-orange  { background: rgba(249, 115, 22, 0.15); color: #fb923c; border: 1px solid rgba(249, 115, 22, 0.25); }
        .badge-info    { background: rgba(6, 182, 212, 0.15); color: #22d3ee; border: 1px solid rgba(6, 182, 212, 0.25); }
        .badge-muted   { background: rgba(100, 116, 139, 0.15); color: #94a3b8; border: 1px solid rgba(100, 116, 139, 0.25); }
        .buy-detail {
            margin-top: 6px;
            display: flex;
            flex-wrap: wrap;
            gap: 4px;
        }
        .buy-detail .badge { font-size: 10.5px; padding: 2px 8px; }
        .buy-reason {
            margin-top: 5px;
            font-size: 11.5px;
            color: #f87171;
            line-height: 1.5;
        }
        .ban-tag {
            display: inline-block;
            background: rgba(239, 68, 68, 0.18);
            color: #fca5a5;
            border: 1px solid rgba(239, 68, 68, 0.3);
            border-radius: 6px;
            padding: 1px 7px;
            font-size: 11px;
            font-weight: 600;
            margin: 1px 2px;
        }
        .note-box {
            background: rgba(245, 158, 11, 0.08);
            border: 1px solid rgba(245, 158, 11, 0.25);
            border-radius: var(--radius-sm);
            padding: 12px 16px;
            margin-bottom: 16px;
            font-size: 13px;
            color: #fbbf24;
            line-height: 1.55;
            display: flex;
            gap: 10px;
            align-items: flex-start;
        }
        .note-box .note-icon {
            flex-shrink: 0;
            font-size: 16px;
            margin-top: 1px;
        }
        /* Table */
        .table-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            overflow: hidden;
            box-shadow: 0 4px 24px rgba(0,0,0,0.25);
        }
        .table-wrapper { overflow-x: auto; }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13.5px;
            min-width: 900px;
        }
        th {
            background: var(--bg-elevated);
            color: var(--text-muted);
            font-weight: 600;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            padding: 14px 16px;
            text-align: left;
            border-bottom: 1px solid var(--border);
            white-space: nowrap;
        }
        td {
            padding: 13px 16px;
            border-bottom: 1px solid var(--border);
            vertical-align: middle;
            white-space: nowrap;
        }
        td.status-cell, td.buy-cell {
            white-space: normal;
            line-height: 1.8;
        }
        tbody tr { transition: background 0.15s; }
        tbody tr:hover { background: rgba(59, 130, 246, 0.04); }
        tbody tr:last-child td { border-bottom: none; }
        .domain-cell {
            font-family: 'JetBrains Mono', monospace;
            font-weight: 500;
            font-size: 13px;
            color: #93c5fd;
        }
        .date-cell {
            font-family: 'JetBrains Mono', monospace;
            font-size: 12.5px;
            color: var(--text-muted);
        }
        .skipped { color: var(--text-dim); font-style: italic; font-size: 12.5px; }
        .error-cell { color: #f87171; }
        /* Rules card */
        .rules-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 16px 20px;
            margin-bottom: 16px;
            font-size: 13px;
            color: var(--text-muted);
        }
        .rules-card h3 {
            font-size: 13px;
            font-weight: 600;
            color: var(--text);
            margin-bottom: 10px;
        }
        .rules-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 12px;
        }
        .rule-item {
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 10px 12px;
        }
        .rule-item strong {
            color: var(--text);
            display: block;
            margin-bottom: 4px;
            font-size: 12.5px;
        }
        .rule-item span { font-size: 12px; line-height: 1.45; }
        /* Modal */
        .modal {
            display: none;
            position: fixed;
            z-index: 1000;
            inset: 0;
            background: rgba(0,0,0,0.6);
            backdrop-filter: blur(6px);
            align-items: center;
            justify-content: center;
            opacity: 0;
            transition: opacity 0.25s;
        }
        .modal.show {
            display: flex;
            opacity: 1;
        }
        .modal-content {
            background: var(--bg-card);
            border: 1px solid var(--border-light);
            padding: 28px;
            border-radius: 16px;
            width: 400px;
            max-width: 95vw;
            box-shadow: 0 20px 50px rgba(0,0,0,0.5);
            transform: translateY(12px);
            transition: transform 0.25s;
        }
        .modal.show .modal-content { transform: translateY(0); }
        .modal-content h3 {
            font-size: 1.1rem;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .close-btn {
            float: right;
            font-size: 22px;
            color: var(--text-dim);
            cursor: pointer;
            line-height: 1;
            margin-top: -4px;
            transition: color 0.15s;
        }
        .close-btn:hover { color: var(--text); }
        .settings-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 0;
            cursor: pointer;
            font-size: 14px;
        }
        .settings-item input {
            width: 17px;
            height: 17px;
            accent-color: var(--primary);
            cursor: pointer;
        }
        .settings-item label { cursor: pointer; user-select: none; }
        .footer {
            text-align: center;
            margin-top: 36px;
            font-size: 13px;
            color: var(--text-dim);
        }
        .footer span {
            background: linear-gradient(90deg, #3b82f6, #8b5cf6, #06b6d4, #3b82f6);
            background-size: 300% 100%;
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            font-weight: 700;
            animation: gradientMove 5s linear infinite;
        }
        @keyframes gradientMove {
            0% { background-position: 0% 50%; }
            100% { background-position: 300% 50%; }
        }
        @media (max-width: 640px) {
            .container { padding: 20px 14px 40px; }
            .delay-box { margin-left: 0; width: 100%; }
        }
        .user-box { display: flex; align-items: center; gap: 12px; font-size: 13px; color: var(--text-muted); }
        .user-box form { margin: 0; }
        .user-box button { padding: 7px 14px; font-size: 13px; }

        /* ===== Tabs & form (tính năng mới) ===== */
        .tabs { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 18px; border-bottom: 1px solid var(--border); }
        .tab-btn {
            background: transparent; color: var(--text-muted); border: 1px solid transparent; border-bottom: none;
            border-radius: 8px 8px 0 0; padding: 10px 16px; font-size: 13.5px; font-weight: 600;
        }
        .tab-btn:hover { color: var(--text); background: var(--bg-elevated); }
        .tab-btn.active { color: #fff; background: var(--bg-card); border-color: var(--border-light); box-shadow: inset 0 2px 0 var(--primary); }
        .tab-sep { width: 1px; background: var(--border-light); margin: 6px 6px; }
        .tab-panel { display: none; }
        .tab-panel.show { display: block; }
        .field {
            width: 100%; padding: 10px 12px; background: var(--bg); border: 1px solid var(--border);
            border-radius: var(--radius-sm); color: var(--text); font-size: 14px; font-family: inherit;
        }
        .field:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.2); }
        .field-mono { font-family: 'JetBrains Mono', monospace; font-size: 13px; }
        textarea.field { height: 86px; resize: vertical; }
        .form-row { display: flex; gap: 12px; flex-wrap: wrap; align-items: flex-end; }
        .form-group { display: flex; flex-direction: column; gap: 6px; flex: 1; min-width: 200px; }
        .form-group label { font-size: 12.5px; color: var(--text-muted); font-weight: 500; }
        .inline-row { display: flex; gap: 6px; }
        .hint { font-size: 12px; color: var(--text-dim); line-height: 1.55; margin-top: 8px; }
        .section-title { font-size: 15px; font-weight: 700; margin-bottom: 6px; }
        .check-grid { display: flex; flex-wrap: wrap; gap: 10px; margin: 14px 0 4px; }
        .check-chip {
            display: inline-flex; align-items: center; gap: 8px; padding: 8px 12px; background: var(--bg);
            border: 1px solid var(--border-light); border-radius: 8px; cursor: pointer; font-size: 13.5px; user-select: none;
        }
        .check-chip input { width: 16px; height: 16px; accent-color: var(--primary); cursor: pointer; }
        .btn-danger { background: linear-gradient(135deg, #ef4444, #dc2626); color: #fff; }
        .btn-sm { padding: 6px 12px; font-size: 12.5px; }
        .rules-edit-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 16px; }
        .reg-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; }
        .reg-card h4 { font-size: 15px; margin-bottom: 12px; }
        .reg-card .form-group { margin-bottom: 10px; }
        .msg { font-size: 13px; min-height: 18px; margin-top: 8px; }
        .msg.ok { color: #4ade80; }
        .msg.err { color: #f87171; }
        .buy-reason.ok { color: #4ade80; }
        .tbl-sm { min-width: 560px; }
        .tag-x {
            display: inline-flex; align-items: center; gap: 4px; background: rgba(239, 68, 68, 0.18); color: #fca5a5;
            border: 1px solid rgba(239, 68, 68, 0.3); border-radius: 6px; padding: 1px 4px 1px 8px; font-size: 11.5px;
            font-weight: 600; margin: 2px;
        }
        .tag-x button { background: none; padding: 0 5px; font-size: 14px; color: #fca5a5; line-height: 1.2; border-radius: 4px; }
        .tag-x button:hover { background: rgba(239, 68, 68, 0.3); }
        .price-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
        .price-card h3 { font-size: 15px; margin-bottom: 8px; }
        .price-card p { font-size: 13px; color: var(--text-muted); margin-bottom: 16px; line-height: 1.55; }
        a.link-btn {
            display: inline-flex; align-items: center; gap: 6px; padding: 10px 18px; font-size: 14px; font-weight: 600;
            border-radius: var(--radius-sm); text-decoration: none; color: #fff;
            background: linear-gradient(135deg, #3b82f6, #2563eb); box-shadow: 0 2px 12px rgba(59, 130, 246, 0.35);
        }
        a.link-btn:hover { transform: translateY(-1px); }
        .user-box .badge { font-size: 10.5px; }

        /* ===== Popup thông báo (hiển thị cho mọi user khi vào / F5 trang) ===== */
        .notice-overlay {
            position: fixed; inset: 0; z-index: 2000; background: rgba(0, 0, 0, 0.65); backdrop-filter: blur(4px);
            opacity: 0; visibility: hidden; transition: opacity 0.25s ease, visibility 0s linear 0.25s;
        }
        .notice-overlay.show { opacity: 1; visibility: visible; transition: opacity 0.25s ease; }
        .notice-dialog {
            position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%) scale(0.94);
            width: min(480px, calc(100vw - 32px)); max-height: calc(100vh - 32px); max-height: calc(100dvh - 32px);
            display: flex; flex-direction: column; text-align: center; padding: 26px 24px 22px;
            background: var(--bg-card); border: 1px solid var(--border-light); border-radius: 16px;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5); transition: transform 0.25s ease;
        }
        .notice-overlay.show .notice-dialog { transform: translate(-50%, -50%) scale(1); }
        .notice-icon { font-size: 30px; line-height: 1; margin-bottom: 10px; flex-shrink: 0; }
        .notice-title { font-size: 1.15rem; font-weight: 700; margin-bottom: 12px; flex-shrink: 0; overflow-wrap: anywhere; }
        .notice-body {
            flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain; white-space: pre-wrap;
            overflow-wrap: anywhere; font-size: 14px; line-height: 1.65; color: var(--text-muted);
            scrollbar-width: thin; scrollbar-color: var(--border-light) transparent;
        }
        .notice-count { margin-top: 16px; font-size: 12.5px; color: var(--text-dim); flex-shrink: 0; }
        .notice-close { margin: 12px auto 0; justify-content: center; min-width: 120px; flex-shrink: 0; }
        @media (prefers-reduced-motion: reduce) {
            .notice-overlay, .notice-overlay.show, .notice-dialog { transition: none; }
        }

        /* ===== Token API GoDaddy (popup + hướng dẫn) ===== */
        .modal-content.gd-modal { width: 640px; max-height: 92vh; overflow-y: auto; scrollbar-width: thin; }
        .gd-alert {
            background: rgba(245, 158, 11, 0.12); border: 1px solid rgba(245, 158, 11, 0.3); color: #fbbf24;
            padding: 10px 12px; border-radius: 10px; font-size: 13px; line-height: 1.55; margin-bottom: 14px;
        }
        .gd-opt {
            display: flex; gap: 10px; align-items: flex-start; padding: 11px 12px; margin-bottom: 8px; cursor: pointer;
            border: 1px solid var(--border-light); border-radius: 10px; font-size: 14px;
        }
        .gd-opt:has(input:checked) { border-color: var(--primary); background: rgba(59, 130, 246, 0.1); }
        .gd-opt input { margin-top: 3px; width: 16px; height: 16px; flex-shrink: 0; cursor: pointer; }
        .gd-opt small { display: block; color: var(--text-dim); font-size: 12px; line-height: 1.5; margin-top: 2px; }
        .gd-actions { display: flex; gap: 8px; margin-top: 14px; }
        .gd-actions .btn-primary { flex: 1; justify-content: center; }
        .gd-steps {
            background: var(--bg); border: 1px solid var(--border-light); border-radius: 10px;
            padding: 12px 14px; margin-top: 14px; font-size: 13px; line-height: 1.6;
        }
        .gd-steps > summary { cursor: pointer; font-weight: 700; font-size: 13.5px; }
        .gd-steps ol { margin: 10px 0 0 18px; padding: 0; }
        .gd-steps li { margin-bottom: 8px; color: var(--text-muted); }
        .gd-steps li b, .gd-steps li code { color: var(--text); }
        .gd-steps code {
            font-family: 'JetBrains Mono', monospace; font-size: 12px; background: var(--bg-elevated);
            padding: 1px 6px; border-radius: 5px;
        }
        .gd-steps a { color: #93c5fd; }
        .gd-steps .gd-note { margin-top: 10px; font-size: 12px; color: var(--text-dim); }
        .gd-token-bar {
            display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 12px;
            font-size: 13px; color: var(--text-muted);
        }
{% if is_admin %}
        /* ===== Admin: toast + các tab quản trị mới ===== */
        .toast-box {
            position: fixed; right: 18px; bottom: 18px; z-index: 3000; display: flex; flex-direction: column;
            gap: 8px; max-width: calc(100vw - 36px); pointer-events: none;
        }
        .toast {
            pointer-events: auto; background: var(--bg-elevated); border: 1px solid var(--border-light);
            border-left: 3px solid var(--primary); color: var(--text); padding: 10px 14px; font-size: 13px;
            border-radius: var(--radius-sm); box-shadow: 0 8px 28px rgba(0, 0, 0, 0.45); animation: toastIn 0.2s ease;
        }
        .toast.ok { border-left-color: var(--success); }
        .toast.err { border-left-color: var(--danger); color: #fca5a5; }
        @keyframes toastIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: none; } }
        .kw-provs { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
        .kw-prov {
            background: var(--bg); color: var(--text-muted); border: 1px solid var(--border-light);
            padding: 8px 14px; font-size: 13.5px;
        }
        .kw-prov:hover { color: var(--text); background: var(--bg-elevated); }
        .kw-prov.active { color: #fff; border-color: var(--primary); background: rgba(59, 130, 246, 0.15); }
        .kw-count { background: var(--bg-elevated); border-radius: 10px; padding: 0 7px; font-size: 11.5px; color: var(--text-muted); }
        select.field { cursor: pointer; }
        textarea.field-text { font-family: inherit; font-size: 14px; }
        .nt-content { white-space: normal; max-width: 360px; overflow-wrap: anywhere; color: var(--text-muted); }
        .nt-current { display: flex; gap: 12px; align-items: flex-start; flex-wrap: wrap; }
        .nt-current > div { flex: 1; min-width: 220px; }
        .row-actions { display: flex; gap: 6px; flex-wrap: wrap; }
{% endif %}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo">
                <div class="logo-icon">◈</div>
                <div>
                    <h1>Domain Buy Checker</h1>
                    <p>Ares · Lọc domain mua được theo registrar</p>
                </div>
            </div>
            <div class="user-box">
                <span>👤 {{ username }}</span>
                {% if is_admin %}<span class="badge badge-info">ADMIN</span>{% endif %}
                <form method="post" action="/logout">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                    <button type="submit" class="btn-secondary">Đăng xuất</button>
                </form>
            </div>
        </div>

        <div class="tabs" id="tabsBar">
            <button class="tab-btn active" data-tab="buy">◈ Kiểm tra mua domain</button>
            <button class="tab-btn" data-tab="transfer">⇄ Kiểm tra Transfer</button>
            <button class="tab-btn" data-tab="price">$ Kiểm tra giá mua mới Godaddy (tham khảo)</button>
            {% if is_admin %}
            <span class="tab-sep"></span>
            <button class="tab-btn" data-tab="rules">⚙ Đuôi cấm / cho phép</button>
            <button class="tab-btn" data-tab="checkopts">☑ Cài đặt kiểm tra</button>
            <button class="tab-btn" data-tab="gdfixed">💰 Giá cố định GoDaddy</button>
            <button class="tab-btn" data-tab="gdtoken">🔑 API GoDaddy</button>
            <button class="tab-btn" data-tab="blocks">🚫 Domain cấm (ẩn)</button>
            <button class="tab-btn" data-tab="keywords">🔤 Cấm Keyword</button>
            <button class="tab-btn" data-tab="notices">📢 Thông báo</button>
            <button class="tab-btn" data-tab="users">👥 Tài khoản</button>
            {% endif %}
        </div>

        <div class="tab-panel show" id="tab-buy">

        <!-- Important note -->
        <div class="note-box">
            <span class="note-icon">⚠️</span>
            <div>
                <strong>Lưu ý quan trọng:</strong>
                Đây là thông tin tham khảo, có thể mua được hay không còn tùy thuộc vào thời điểm và quy định riêng của từng nhà cung cấp.
            </div>
        </div>

        <!-- Rules summary (tự cập nhật theo cấu hình admin) -->
        <div class="rules-card">
            <h3>◈ Tiêu chí cấm mua theo Registrar</h3>
            <div class="rules-grid" id="rulesGrid"></div>
        </div>

        <!-- Input -->
        <div class="card">
            <textarea id="domainList" placeholder="Nhập domain (mỗi dòng 1 domain). Hỗ trợ dán kèm giá tiền / ký tự lạ — hệ thống tự lọc.&#10;google.com&#10;example.co.uk&#10;india-shop.in&#10;test.de"></textarea>
            <div class="action-bar">
                <button id="btnCheck" class="btn-primary" onclick="startCheck(false)">▶ Bắt đầu kiểm tra</button>
                <button id="btnRetry" class="btn-warning" onclick="startCheck(true)" disabled>↻ Retry lỗi</button>
                <button class="btn-secondary" onclick="openSettings()">⚙ Cài đặt</button>
                <div class="delay-box">
                    <label for="delayMs">Delay</label>
                    <input type="number" id="delayMs" value="500" min="0" step="100" title="ms giữa mỗi domain">
                    <span>ms</span>
                </div>
            </div>
            <div class="progress" id="progressText">Sẵn sàng kiểm tra</div>
        </div>

        <!-- Legend -->
        <div class="legend" id="legendBox">
            <div class="legend-title">◈ Chú thích trạng thái (chỉ hiện những trạng thái đang có trong kết quả)</div>
            <div class="legend-groups">
                <div class="legend-group" id="legendBuyGroup">
                    <div class="legend-group-title">Khả năng mua</div>
                    <div class="legend-rows">
                        <div class="legend-row" data-key="canBuy">
                            <span class="badge badge-success">CÓ THỂ MUA</span>
                            <span>Chưa đăng ký · registrar cho phép</span>
                        </div>
                        <div class="legend-row" data-key="cannotBuy">
                            <span class="badge badge-danger">KHÔNG MUA ĐƯỢC</span>
                            <span>TLD cấm registrar · CF Banned · Registry Policy</span>
                        </div>
                        <div class="legend-row" data-key="unknownBuy">
                            <span class="badge badge-warning">CHƯA XÁC ĐỊNH</span>
                            <span>Chưa xác định được / lỗi Cloudflare · hãy thử kiểm tra lại domain này</span>
                        </div>
                        <div class="legend-row" data-key="daDK">
                            <span class="badge badge-muted">ĐÃ ĐĂNG KÝ</span>
                            <span>Domain đã có chủ · không mua được</span>
                        </div>
                    </div>
                </div>
                <div class="legend-group" id="legendDomainGroup">
                    <div class="legend-group-title">Trạng thái Domain</div>
                    <div class="legend-rows">
                        <div class="legend-row" data-key="active">
                            <span class="badge badge-success">Active / Không bị lock</span>
                            <span>Hoạt động bình thường</span>
                        </div>
                        <div class="legend-row" data-key="serverHold">
                            <span class="badge badge-danger">serverHold</span>
                            <span>Bị tạm giữ · không resolve DNS</span>
                        </div>
                        <div class="legend-row" data-key="clientHold">
                            <span class="badge badge-danger">clientHold</span>
                            <span>Bị tạm giữ · không resolve DNS</span>
                        </div>
                        <div class="legend-row" data-key="transferLock">
                            <span class="badge badge-warning">Khóa Transfer</span>
                            <span>Không chuyển registrar được</span>
                        </div>
                        <div class="legend-row" data-key="pendingTransfer">
                            <span class="badge badge-orange">Đang chuyển Registrar</span>
                            <span>Đang trong quá trình transfer</span>
                        </div>
                        <div class="legend-row" data-key="updateLock">
                            <span class="badge badge-muted">Khóa Update / Delete</span>
                            <span>Không sửa WHOIS / xóa được</span>
                        </div>
                        <div class="legend-row" data-key="redemption">
                            <span class="badge badge-danger">Redemption / Pending Delete</span>
                            <span>Sắp xóa hoặc đang chuộc</span>
                        </div>
                        <div class="legend-row" data-key="gracePeriod">
                            <span class="badge badge-warning">Grace / Pending / Inactive</span>
                            <span>Đang trong giai đoạn gia hạn, chờ xử lý hoặc chưa có NS</span>
                        </div>
                        <div class="legend-row" data-key="chuaDK">
                            <span class="badge badge-success">Chưa đăng ký</span>
                            <span>Domain chưa đăng ký · có thể mua</span>
                        </div>
                        <div class="legend-row" data-key="restricted">
                            <span class="badge badge-danger">Không thể đăng ký</span>
                            <span>Bị Registry Policy cấm</span>
                        </div>
                    </div>
                </div>
                <div class="legend-group" id="legendCfGroup">
                    <div class="legend-group-title">Cloudflare Banned</div>
                    <div class="legend-rows">
                        <div class="legend-row" data-key="cfSach">
                            <span class="badge badge-success">Sạch</span>
                            <span>Có thể add vào Cloudflare</span>
                        </div>
                        <div class="legend-row" data-key="cfBanned">
                            <span class="badge badge-danger">BANNED</span>
                            <span>Bị Cloudflare cấm thêm</span>
                        </div>
                        <div class="legend-row" data-key="cfChuaDK">
                            <span class="badge badge-info">Sạch (Chưa ĐK)</span>
                            <span>Chưa đăng ký · nên mua</span>
                        </div>
                        <div class="legend-row" data-key="cfTldCam">
                            <span class="badge badge-warning">Đuôi TLD bị CF cấm</span>
                            <span>TLD không được CF hỗ trợ</span>
                        </div>
                        <div class="legend-row" data-key="cfChanAdd">
                            <span class="badge badge-danger">Bị CF Chặn Add</span>
                            <span>Cloudflare từ chối thêm domain</span>
                        </div>
                        <div class="legend-row" data-key="cfOther">
                            <span class="badge badge-muted">Lỗi CF / Không rõ</span>
                            <span>Lỗi API hoặc trạng thái không xác định</span>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Results Table -->
        <div class="table-card">
            <div class="table-wrapper">
                <table>
                    <thead>
                        <tr id="tableHeader"></tr>
                    </thead>
                    <tbody id="resultBody"></tbody>
                </table>
            </div>
        </div>
        </div><!-- /tab-buy -->

        <!-- ================= TAB: KIỂM TRA TRANSFER ================= -->
        <div class="tab-panel" id="tab-transfer">
            <div class="note-box">
                <span class="note-icon">ℹ️</span>
                <div>
                    <strong>Điều kiện đủ transfer:</strong> domain đã đăng ký <b>hơn 60 ngày</b> (và hơn 60 ngày kể từ lần transfer gần nhất nếu có)
                    và <b>không bị chặn transfer</b> (serverTransferProhibited, pendingTransfer, Redemption / Pending Delete, serverHold).
                    Riêng <b>clientTransferProhibited</b> vẫn báo vàng <b>Có thể chuyển</b> — cần liên hệ IT để mở khóa domain.
                    Dữ liệu lấy từ WHOIS/RDAP công khai nên chỉ mang tính tham khảo; một số ccTLD có quy định riêng và khi chuyển vẫn cần mã Auth/EPP từ registrar hiện tại.
                </div>
            </div>
            <div class="card">
                <textarea id="tfList" placeholder="Nhập domain cần kiểm tra transfer (mỗi dòng 1 domain)&#10;example.com&#10;example.net"></textarea>
                <div class="action-bar">
                    <button id="btnTf" class="btn-primary" onclick="startTransfer(false)">▶ Kiểm tra Transfer</button>
                    <button id="btnTfRetry" class="btn-warning" onclick="startTransfer(true)" disabled>↻ Retry lỗi</button>
                    <div class="delay-box">
                        <label for="tfDelay">Delay</label>
                        <input type="number" id="tfDelay" value="300" min="0" step="100" title="ms giữa mỗi domain">
                        <span>ms</span>
                    </div>
                </div>
                <div class="progress" id="tfProgress">Sẵn sàng kiểm tra</div>
            </div>
            <div class="table-card">
                <div class="table-wrapper">
                    <table>
                        <thead><tr><th>Domain</th><th>Kết quả</th><th>Ngày đăng ký</th><th>Tuổi domain</th><th>Nhà đăng ký</th><th>Trạng thái Domain</th></tr></thead>
                        <tbody id="tfBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

{% macro gd_steps() %}
        <details class="gd-steps" open>
            <summary>📘 Cách tạo API token GoDaddy (khoảng 2 phút, miễn phí)</summary>
            <ol>
                <li>Mở <a href="https://developer.godaddy.com/personal-access-token" target="_blank" rel="noopener noreferrer">developer.godaddy.com/personal-access-token</a> và đăng nhập bằng tài khoản GoDaddy.
                    Chưa có tài khoản thì tạo miễn phí tại <a href="https://sso.godaddy.com" target="_blank" rel="noopener noreferrer">sso.godaddy.com</a>, xác nhận email rồi quay lại trang này.</li>
                <li>Bấm nút <b>+ Generate Token</b>.</li>
                <li>Ở phần chọn quyền (scope), chỉ cần tick <code>domains.domain:read</code> (quyền đọc: kiểm tra domain và giá).
                    Nếu thấy nhóm <b>Domains &amp; DNS</b> thì mở rộng ra và chọn riêng mục đọc — <b>không</b> cần cấp quyền tạo / sửa / xóa domain.</li>
                <li>Bấm tạo (Generate), hộp thoại <b>Copy your new token</b> hiện ra → bấm biểu tượng copy.
                    <b>Token chỉ hiện đúng 1 lần</b>, đóng hộp thoại là không xem lại được (lỡ mất thì tạo token mới).</li>
                <li>Dán token vào ô <b>Personal Access Token</b> ở trên rồi bấm <b>Lưu</b>. Hệ thống sẽ gọi thử GoDaddy để xác nhận token dùng được.</li>
            </ol>
            <div class="gd-note">
                Mỗi token được GoDaddy cho tối đa khoảng 60 lượt kiểm tra mỗi phút, nên token cá nhân của bạn không bị ảnh hưởng bởi người khác.
                Cần dán đúng <b>Personal Access Token</b>, không phải cặp Key / Secret kiểu cũ. Token chỉ có quyền đọc nên không thể mua hay sửa domain.
                Gặp lỗi 401 nghĩa là token sai hoặc đã bị thu hồi; lỗi 403 nghĩa là token thiếu quyền <code>domains.domain:read</code>.
            </div>
        </details>
{% endmacro %}

        <!-- ================= TAB: KIỂM TRA GIÁ GODADDY (API) ================= -->
        <div class="tab-panel" id="tab-price">
            <div class="note-box">
                <span class="note-icon">⚠️</span>
                <div>
                    <strong>Giá đăng ký mới 1 năm trên GoDaddy</strong>, đã cộng sẵn <b>VAT {{ gd_vat_pct }}%</b> và quy đổi theo tỷ giá <b>1 USD = {{ gd_rate }} VNĐ</b>.
                    Giá lấy từ API GoDaddy nên chỉ mang tính tham khảo (giá chính thức chốt lúc mua).
                    Nếu giá domain rẻ bất thường, vui lòng liên hệ IT mua domain để được hỗ trợ kiểm tra giá.
                </div>
            </div>
            <div class="card">
                <textarea id="gdList" placeholder="Nhập domain cần xem giá (mỗi dòng 1 domain)&#10;example.com&#10;example.net"></textarea>
                <div class="action-bar">
                    <button id="btnGd" class="btn-primary" onclick="startPrice(false)">▶ Kiểm tra giá</button>
                    <button id="btnGdRetry" class="btn-warning" onclick="startPrice(true)" disabled>↻ Retry lỗi</button>
                    <div class="delay-box">
                        <label for="gdDelay">Delay</label>
                        <input type="number" id="gdDelay" value="0" min="0" step="100" title="ms giữa mỗi domain (server đã tự giãn cách để không vượt 60 req/phút của GoDaddy)">
                        <span>ms</span>
                    </div>
                </div>
                <div class="progress" id="gdProgress">Sẵn sàng kiểm tra</div>
                <div class="gd-token-bar">
{% if is_admin %}
                    <span>🔑 Đang dùng token hệ thống</span>
                    <button type="button" class="btn-secondary" onclick="showTab('gdtoken')">Xem / đổi token</button>
{% else %}
                    <span id="gdTokenStatus">🔑 Đang dùng token hệ thống</span>
                    <button type="button" class="btn-secondary" onclick="openGdToken('', false)">🔑 API Token</button>
{% endif %}
                </div>
            </div>
            <div class="table-card">
                <div class="table-wrapper">
                    <table>
                        <thead><tr><th>Domain</th><th>Kết quả</th><th>Giá gốc 1 năm (USD)</th><th>Giá + VAT {{ gd_vat_pct }}% (USD)</th><th>Quy đổi (VNĐ)</th></tr></thead>
                        <tbody id="gdBody"></tbody>
                    </table>
                </div>
            </div>
            <div class="price-grid">
                <div class="card price-card">
                    <h3>🛒 Xem trực tiếp trên GoDaddy</h3>
                    <p>Liên kết dự phòng khi API lỗi hoặc cần đối chiếu giá: mở Bulk Domain Search của GoDaddy ở tab mới.</p>
                    <a class="link-btn" href="https://www.godaddy.com/en/domains/bulk-domain-search" target="_blank" rel="noopener noreferrer">↗ Mở GoDaddy Bulk Domain Search</a>
                </div>
                <div class="card price-card">
                    <h3>⇄ Giá transfer về GoDaddy</h3>
                    <p>Mở trang Domain Transfer của GoDaddy ở tab mới để kiểm tra giá transfer.
                       Đây chỉ là liên kết sang GoDaddy — giá transfer không kiểm tra trên website này.</p>
                    <a class="link-btn" href="https://www.godaddy.com/en/domains/domain-transfer" target="_blank" rel="noopener noreferrer">↗ Mở GoDaddy Domain Transfer</a>
                </div>
            </div>
        </div>

{% if is_admin %}
        <!-- ================= TAB (ADMIN): ĐUÔI CẤM / CHO PHÉP ================= -->
        <div class="tab-panel" id="tab-rules">
            <div class="note-box">
                <span class="note-icon">⚙</span>
                <div>
                    <strong>Chỉnh đuôi cấm / cho phép đặc biệt theo từng nhà cung cấp</strong> (mỗi dòng hoặc cách nhau bằng dấu cách/phẩy).<br>
                    <code>.uk</code> = cả đuôi .uk và mọi .xx.uk (.co.uk, .org.uk…) · <code>.co.uk</code> = chỉ đúng đuôi đó · <code>*.uk</code> = chỉ các .xx.uk (không gồm .uk thuần).<br>
                    Đuôi cụ thể hơn thắng đuôi chung; cùng mức thì "cho phép" thắng. Từ khóa theo dạng <code>.in:india</code> (đuôi .in mà tên domain chứa "india" thì cấm).
                </div>
            </div>
            <div class="rules-edit-grid" id="rulesEditor"><div class="skipped">Đang tải…</div></div>
        </div>

        <!-- ================= TAB (ADMIN): CÀI ĐẶT KIỂM TRA ================= -->
        <div class="tab-panel" id="tab-checkopts">
            <div class="note-box">
                <span class="note-icon">☑</span>
                <div>
                    <strong>Cài đặt kiểm tra áp dụng cho TẤT CẢ user.</strong>
                    Mục nào được tick sẽ hiện trong phần "Cài đặt" của tab Kiểm tra mua domain để user chọn.
                    Mục nào <b>không tick</b> thì user không thấy, không chọn được và hệ thống sẽ không chạy mục đó
                    (ví dụ bỏ tick Cloudflare Banned để ngừng gọi API Cloudflare khi đang bị rate limit).
                </div>
            </div>
            <div class="card">
                <div class="section-title">Các mục kiểm tra cho phép</div>
                <div id="aoList"><div class="skipped">Đang tải…</div></div>
                <div class="msg err" id="aoMsg"></div>
                <button class="btn-primary" id="btnAoSave" type="button" style="margin-top:14px;">Lưu cài đặt cho tất cả user</button>
            </div>
        </div>

        <!-- ================= TAB (ADMIN): GIÁ CỐ ĐỊNH GODADDY ================= -->
        <div class="tab-panel" id="tab-gdfixed">
            <div class="note-box">
                <span class="note-icon">💰</span>
                <div>
                    <strong>Set cứng giá theo đuôi domain cho tab "Kiểm tra giá mua mới GoDaddy".</strong>
                    Mỗi dòng 1 đuôi theo dạng <code>đuôi,giá</code>, ví dụ <code>.com.co,200.000</code> → mọi domain đuôi .com.co sẽ báo <b>200.000 ₫</b>.<br>
                    Giá nhập là <b>VNĐ đã gồm {{ gd_vat_pct }}% thuế và phí</b> (hiển thị đúng như nhập, không cộng thêm gì nữa).
                    Nhập <code>200.000</code> hay <code>200,000</code> đều được — hệ thống tự chuyển sang dấu chấm.<br>
                    Đuôi dài hơn thắng đuôi ngắn (<code>.com.co</code> thắng <code>.co</code>). Hệ thống vẫn hỏi GoDaddy xem domain còn đăng ký được không; chỉ khi còn trống mới thay bằng giá cố định (domain đã bị đăng ký, premium hoặc lỗi API giữ nguyên kết quả GoDaddy). Dòng bắt đầu bằng <code>#</code> bị bỏ qua.
                </div>
            </div>
            <div class="card">
                <div class="section-title">Danh sách giá cố định</div>
                <textarea class="field field-mono" id="gfInput" style="height:240px" placeholder=".com.co,200.000&#10;.xyz,150000&#10;.net.vn,1,200,000"></textarea>
                <div class="action-bar">
                    <button class="btn-primary" id="btnGfSave" type="button">Lưu giá cố định</button>
                    <button class="btn-secondary" id="btnGfReload" type="button">↻ Tải lại</button>
                    <span class="msg" id="gfMsg"></span>
                </div>
            </div>
        </div>

        <!-- ================= TAB (ADMIN): TOKEN API GODADDY ================= -->
        <div class="tab-panel" id="tab-gdtoken">
            <div class="note-box">
                <span class="note-icon">🔑</span>
                <div>
                    <strong>Token API GoDaddy dùng chung của hệ thống.</strong>
                    Mọi tài khoản mặc định dùng token này cho tab "Kiểm tra giá mua mới GoDaddy". Khi GoDaddy báo giới hạn tốc độ hoặc token lỗi,
                    người dùng sẽ được mở popup để nhập token cá nhân (lưu vĩnh viễn theo tài khoản của họ).
                    Giá trị lưu ở đây <b>ghi đè</b> biến môi trường <code>GODADDY_PAT</code> và có hiệu lực ngay, không cần khởi động lại.
                </div>
            </div>
            <div class="card">
                <div class="section-title">Token hệ thống</div>
                <div class="form-group">
                    <label for="gtInput">Personal Access Token</label>
                    <div class="inline-row">
                        <input class="field field-mono" id="gtInput" type="password" autocomplete="off" spellcheck="false" placeholder="Dán token GoDaddy (quyền domains.domain:read)">
                        <button type="button" class="btn-secondary" id="btnGtToggle" title="Hiện / ẩn token">👁</button>
                        <button type="button" class="btn-secondary" id="btnGtCopy" title="Sao chép token">⧉</button>
                    </div>
                </div>
                <div class="hint" id="gtSource"></div>
                <div class="action-bar">
                    <button class="btn-primary" id="btnGtSave" type="button">Lưu token</button>
                    <button class="btn-secondary" id="btnGtReload" type="button">↻ Tải lại</button>
                    <button class="btn-secondary" id="btnGtClear" type="button" title="Xóa giá trị đã lưu, quay về biến môi trường GODADDY_PAT">Xóa (về biến môi trường)</button>
                    <span class="msg" id="gtMsg"></span>
                </div>
            </div>
            <div class="card">
                {{ gd_steps() }}
            </div>
        </div>

        <!-- ================= TAB (ADMIN): DOMAIN CẤM ================= -->
        <div class="tab-panel" id="tab-blocks">
            <div class="card">
                <div class="section-title">Thêm domain vào danh sách cấm (ẩn)</div>
                <p class="hint" style="margin-top:0">Các domain này sẽ bị tính là KHÔNG MUA ĐƯỢC tại những nhà cung cấp bạn chọn. Danh sách chỉ admin xem và chỉnh sửa; người dùng khác chỉ thấy kết quả bị cấm khi kiểm tra.</p>
                <textarea id="blkInput" style="margin-top:12px" placeholder="Dán danh sách domain (mỗi dòng 1 domain, hoặc cách nhau bằng dấu cách / phẩy)&#10;example.com&#10;example.net"></textarea>
                <div class="check-grid" id="blkRegs"></div>
                <div class="action-bar">
                    <button class="btn-primary" id="btnBlkAdd">+ Thêm vào danh sách cấm</button>
                    <span class="msg" id="blkMsg"></span>
                </div>
            </div>
            <div class="card">
                <div class="form-row">
                    <div class="form-group"><label for="blkSearch">Tìm domain trong danh sách</label>
                        <input class="field field-mono" id="blkSearch" placeholder="vd: example" autocomplete="off"></div>
                    <button class="btn-secondary" id="btnBlkReload">↻ Tải lại</button>
                </div>
                <div class="hint" id="blkCount"></div>
            </div>
            <div class="table-card">
                <div class="table-wrapper">
                    <table class="tbl-sm">
                        <thead><tr><th>Domain</th><th>Bị cấm tại</th><th>Thêm bởi</th><th>Thời gian</th><th></th></tr></thead>
                        <tbody id="blkBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- ================= TAB (ADMIN): CẤM KEYWORD THEO NHÀ CUNG CẤP ================= -->
        <div class="tab-panel" id="tab-keywords">
            <div class="note-box">
                <span class="note-icon">🔤</span>
                <div>
                    <strong>Keyword bị cấm theo từng nhà cung cấp.</strong>
                    Domain có <b>tên</b> (phần trước đuôi) chứa keyword đang bật sẽ bị tính là KHÔNG MUA ĐƯỢC tại đúng nhà cung cấp đó —
                    keyword của nhà cung cấp này không áp dụng cho nhà cung cấp khác. Không phân biệt hoa/thường (<code>Bitcoin</code> = <code>bitcoin</code>).
                    Danh sách chỉ admin xem và chỉnh sửa.
                </div>
            </div>
            <div class="card">
                <div class="section-title">Nhà cung cấp</div>
                <div class="kw-provs" id="kwProviders"></div>
            </div>
            <div class="card">
                <div class="section-title">Thêm keyword cấm</div>
                <form id="kwForm" class="form-row" style="margin-top:12px" autocomplete="off">
                    <div class="form-group" style="max-width:220px"><label for="kwProviderSel">Nhà cung cấp</label>
                        <select class="field" id="kwProviderSel"></select></div>
                    <div class="form-group"><label for="kwInput">Keyword</label>
                        <input class="field field-mono" id="kwInput" maxlength="63" autocomplete="off" placeholder="vd: bitcoin"></div>
                    <div class="form-group" style="max-width:170px;min-width:150px"><label for="kwStatusSel">Trạng thái</label>
                        <select class="field" id="kwStatusSel"><option value="active">Đang cấm</option><option value="disabled">Tạm tắt</option></select></div>
                    <button class="btn-primary" id="btnKwAdd" type="submit">+ Thêm keyword</button>
                </form>
                <div class="msg" id="kwMsg"></div>
            </div>
            <div class="card">
                <div class="form-row">
                    <div class="form-group"><label for="kwSearch">Tìm keyword của nhà cung cấp đang chọn</label>
                        <input class="field field-mono" id="kwSearch" placeholder="vd: bitcoin" autocomplete="off"></div>
                    <button class="btn-secondary" id="btnKwReload" type="button">↻ Tải lại</button>
                </div>
                <div class="hint" id="kwCount"></div>
            </div>
            <div class="table-card">
                <div class="table-wrapper">
                    <table class="tbl-sm">
                        <thead><tr><th>Keyword</th><th>Trạng thái</th><th>Thêm bởi</th><th>Cập nhật</th><th></th></tr></thead>
                        <tbody id="kwBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- ================= TAB (ADMIN): THÔNG BÁO POPUP ================= -->
        <div class="tab-panel" id="tab-notices">
            <div class="note-box">
                <span class="note-icon">📢</span>
                <div>
                    <strong>Thông báo popup cho người dùng.</strong>
                    Thông báo đang bật sẽ hiện giữa màn hình mỗi khi người dùng vào site hoặc tải lại trang (F5), tự đóng sau 5 giây.
                    Chỉ có <b>1 thông báo</b> được bật tại một thời điểm — bật thông báo mới sẽ tự tắt thông báo đang bật trước đó.
                </div>
            </div>
            <div class="card">
                <div class="section-title">Thông báo hiện tại</div>
                <div id="ntCurrent" style="margin-top:10px"><div class="skipped">Đang tải…</div></div>
            </div>
            <div class="card">
                <div class="section-title" id="ntFormTitle">Tạo thông báo mới</div>
                <div class="form-group" style="margin-top:12px"><label for="ntTitle">Title</label>
                    <input class="field" id="ntTitle" maxlength="120" autocomplete="off" value="Thông báo từ admin"></div>
                <div class="form-group" style="margin-top:12px"><label for="ntContent">Nội dung</label>
                    <textarea class="field field-text" id="ntContent" maxlength="5000" style="height:140px" placeholder="Nhập nội dung thông báo hiển thị cho người dùng…"></textarea>
                    <div class="hint" id="ntLen" style="margin-top:0"></div></div>
                <div class="check-grid">
                    <label class="check-chip"><input type="checkbox" id="ntActive" checked> Bật thông báo (hiển thị cho người dùng)</label>
                </div>
                <div class="action-bar">
                    <button class="btn-secondary" id="btnNtPreview" type="button">👁 Preview</button>
                    <button class="btn-primary" id="btnNtSave" type="button">Lưu thông báo</button>
                    <button class="btn-secondary" id="btnNtCancel" type="button" style="display:none">Hủy chỉnh sửa</button>
                    <span class="msg" id="ntMsg"></span>
                </div>
                <p class="hint">Nội dung hiển thị dạng văn bản thuần (giữ nguyên xuống dòng), tối đa 5000 ký tự. Để trống Title sẽ dùng "Thông báo từ admin".</p>
            </div>
            <div class="table-card">
                <div class="table-wrapper">
                    <table class="tbl-sm">
                        <thead><tr><th>Title</th><th>Nội dung</th><th>Trạng thái</th><th>Cập nhật</th><th></th></tr></thead>
                        <tbody id="ntBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- ================= TAB (ADMIN): TÀI KHOẢN ================= -->
        <div class="tab-panel" id="tab-users">
            <div class="note-box" id="pwWarn" style="display:none">
                <span class="note-icon">⚠️</span>
                <div>Tài khoản <b>admin</b> vẫn đang dùng mật khẩu mặc định. Hãy bấm "Sửa" ở dòng admin và đổi mật khẩu ngay.</div>
            </div>
            <div class="card">
                <div class="section-title">Tạo tài khoản mới</div>
                <div class="form-row" style="margin-top:12px">
                    <div class="form-group"><label for="nuName">Tên đăng nhập</label>
                        <input class="field" id="nuName" maxlength="32" autocomplete="off" placeholder="3–32 ký tự: chữ, số, _ . -"></div>
                    <div class="form-group"><label for="nuPass">Mật khẩu</label>
                        <div class="inline-row">
                            <input class="field field-mono" id="nuPass" type="text" autocomplete="off" placeholder="Tối thiểu 6 ký tự">
                            <button type="button" class="btn-secondary" id="btnNuRand" title="Tạo mật khẩu ngẫu nhiên 8 ký tự">🎲 Ngẫu nhiên</button>
                        </div></div>
                    <button class="btn-primary" id="btnCreateUser">+ Tạo tài khoản</button>
                </div>
                <div class="msg" id="nuMsg"></div>
                <p class="hint">Mật khẩu được mã hóa khi lưu nên không xem lại được — hãy sao chép gửi cho người dùng trước khi rời trang. Quên mật khẩu thì dùng "Sửa" để đặt lại. Chỉ tài khoản tên <b>admin</b> mới có quyền quản trị.</p>
            </div>
            <div class="table-card">
                <div class="table-wrapper">
                    <table class="tbl-sm">
                        <thead><tr><th>Tên đăng nhập</th><th>Quyền</th><th>Tạo lúc</th><th>Cập nhật</th><th></th></tr></thead>
                        <tbody id="userBody"></tbody>
                    </table>
                </div>
            </div>
        </div>
{% endif %}

        <div class="footer">
            DEV by <span>Ares</span>
        </div>
    </div>

{% if not is_admin %}
    <!-- Popup token API GoDaddy -->
    <div id="gdTokenModal" class="modal">
        <div class="modal-content gd-modal">
            <span class="close-btn" onclick="closeGdToken()">&times;</span>
            <h3>🔑 API Token GoDaddy</h3>
            <div class="gd-alert" id="gdTokenReason" style="display:none"></div>
            <label class="gd-opt">
                <input type="radio" name="gdMode" value="system">
                <span><b>Dùng token hệ thống</b> (mặc định)
                    <small>Dùng chung với mọi người nên có thể bị GoDaddy giới hạn tốc độ khi nhiều người cùng kiểm tra.</small></span>
            </label>
            <label class="gd-opt">
                <input type="radio" name="gdMode" value="personal">
                <span><b>Dùng token cá nhân của tôi</b>
                    <small>Token tạo từ tài khoản GoDaddy của bạn, có hạn mức riêng. Được lưu vĩnh viễn theo tài khoản, lần sau không phải nhập lại.</small></span>
            </label>
            <div id="gdPersonalBox">
                <div class="form-group" style="margin-top:12px">
                    <label for="gdTokenInput">Personal Access Token</label>
                    <input class="field field-mono" id="gdTokenInput" type="text" autocomplete="off" spellcheck="false" placeholder="Dán token vào đây">
                </div>
                <div class="hint" id="gdSavedHint"></div>
            </div>
            <div class="msg" id="gdTokenMsg"></div>
            <div class="gd-actions">
                <button class="btn-primary" id="btnGdTokenSave" type="button">Lưu &amp; dùng</button>
                <button class="btn-secondary" type="button" onclick="closeGdToken()">Đóng</button>
            </div>
            <div id="gdStepsBox">{{ gd_steps() }}</div>
        </div>
    </div>
{% endif %}

    <!-- Settings Modal -->
    <div id="settingsModal" class="modal">
        <div class="modal-content">
            <span class="close-btn" onclick="closeSettings()">&times;</span>
            <h3>⚙ Cài đặt kiểm tra</h3>
            <div class="settings-item">
                <input type="checkbox" id="chk_buy" checked>
                <label for="chk_buy">Khả năng mua (theo registrar)</label>
            </div>
            <div class="settings-item">
                <input type="checkbox" id="chk_registrar" checked>
                <label for="chk_registrar">Nhà đăng ký (Registrar)</label>
            </div>
            <div class="settings-item">
                <input type="checkbox" id="chk_dates" checked>
                <label for="chk_dates">Ngày đăng ký</label>
            </div>
            <div class="settings-item">
                <input type="checkbox" id="chk_cf" checked>
                <label for="chk_cf">Cloudflare Banned</label>
            </div>
            <div class="settings-item">
                <input type="checkbox" id="chk_hold" checked>
                <label for="chk_hold">Trạng thái Domain (Hold / Lock)</label>
            </div>
            <button class="btn-primary" style="margin-top: 22px; width: 100%; justify-content: center;" onclick="closeSettings()">Lưu cài đặt</button>
        </div>
    </div>


{% if is_admin %}
    <!-- Edit user Modal -->
    <div id="userModal" class="modal">
        <div class="modal-content">
            <span class="close-btn" id="userModalClose">&times;</span>
            <h3>✎ Sửa tài khoản</h3>
            <input type="hidden" id="euOld">
            <div class="form-group"><label for="euName">Tên đăng nhập</label>
                <input class="field" id="euName" maxlength="32" autocomplete="off"></div>
            <div class="form-group" style="margin-top:14px"><label for="euPass">Mật khẩu mới (để trống = giữ nguyên)</label>
                <div class="inline-row">
                    <input class="field field-mono" id="euPass" type="text" autocomplete="off">
                    <button type="button" class="btn-secondary" id="btnEuRand" title="Tạo mật khẩu ngẫu nhiên 8 ký tự">🎲</button>
                </div></div>
            <div class="msg err" id="euMsg"></div>
            <button class="btn-primary" id="btnEuSave" style="margin-top:14px; width:100%; justify-content:center;">Lưu thay đổi</button>
        </div>
    </div>

    <!-- Edit keyword Modal -->
    <div id="kwModal" class="modal">
        <div class="modal-content">
            <span class="close-btn" id="kwModalClose">&times;</span>
            <h3>✎ Sửa keyword</h3>
            <div class="hint" style="margin:-10px 0 14px">Nhà cung cấp: <b id="kwEditProv"></b></div>
            <div class="form-group"><label for="kwEditInput">Keyword</label>
                <input class="field field-mono" id="kwEditInput" maxlength="63" autocomplete="off"></div>
            <div class="form-group" style="margin-top:14px"><label for="kwEditStatus">Trạng thái</label>
                <select class="field" id="kwEditStatus"><option value="active">Đang cấm</option><option value="disabled">Tạm tắt</option></select></div>
            <div class="msg err" id="kwEditMsg"></div>
            <button class="btn-primary" id="btnKwEditSave" type="button" style="margin-top:14px; width:100%; justify-content:center;">Lưu thay đổi</button>
        </div>
    </div>
    <div class="toast-box" id="toastBox" aria-live="polite"></div>
{% endif %}

    <!-- Popup thông báo từ admin (nội dung lấy từ /api/notifications/active, không hard-code) -->
    <div id="noticeOverlay" class="notice-overlay" aria-hidden="true">
        <div class="notice-dialog" role="dialog" aria-modal="true" aria-labelledby="noticeTitle" aria-describedby="noticeBody">
            <div class="notice-icon" aria-hidden="true">📢</div>
            <h3 class="notice-title" id="noticeTitle"></h3>
            <div class="notice-body" id="noticeBody"></div>
            <div class="notice-count" id="noticeCount"></div>
            <button type="button" class="btn-primary notice-close" id="noticeClose">Đóng</button>
        </div>
    </div>
    <script>
        const CSRF_TOKEN = "{{ csrf_token }}";
        const modal = document.getElementById("settingsModal");
        const CHECK_OPT_DEFS = {{ check_option_defs|tojson }};
        let ALLOWED_OPTIONS = {{ check_options|tojson }};
        function applyAllowedOptions() {
            CHECK_OPT_DEFS.forEach(function(d) {
                const k = d[0];
                const box = document.getElementById('chk_' + k.replace('check_', ''));
                if (!box) return;
                const ok = ALLOWED_OPTIONS[k] !== false;
                const item = box.closest('.settings-item');
                if (item) item.style.display = ok ? '' : 'none';
                if (!ok) { box.checked = false; box.dataset.off = '1'; }
                else if (box.dataset.off === '1') { box.checked = true; delete box.dataset.off; }
            });
        }
        async function refreshAllowedOptions() {
            try {
                const r = await fetch('/api/check-options', { headers: { 'X-CSRF-Token': CSRF_TOKEN } });
                if (r.ok) {
                    const d = await r.json();
                    if (d && d.options) { ALLOWED_OPTIONS = d.options; applyAllowedOptions(); }
                }
            } catch (e) { /* giữ cấu hình hiện tại; server vẫn tự chặn mục không được phép */ }
        }
        function openSettings() { modal.classList.add("show"); refreshAllowedOptions(); }
        function closeSettings() { modal.classList.remove("show"); }
        window.onclick = function(e) { if (e.target === modal) closeSettings(); };

        let failedDomains = [];
        let seenLegendKeys = new Set();

        function getOptions() {
            const o = {};
            CHECK_OPT_DEFS.forEach(function(d) {
                const k = d[0];
                const box = document.getElementById('chk_' + k.replace('check_', ''));
                o[k] = ALLOWED_OPTIONS[k] !== false && !!(box && box.checked);
            });
            return o;
        }
        applyAllowedOptions();

        function buildHeader(options) {
            const tr = document.getElementById('tableHeader');
            let html = '<th>Domain</th>';
            if (options.check_buy) html += '<th>Có thể mua?</th>';
            if (options.check_registrar) html += '<th>Nhà đăng ký</th>';
            if (options.check_dates) html += '<th>Ngày đăng ký</th>';
            if (options.check_cf) html += '<th>Cloudflare Banned</th>';
            if (options.check_hold) html += '<th>Trạng thái Domain</th>';
            tr.innerHTML = html;
        }

        function countVisibleCols(options) {
            let n = 1;
            if (options.check_buy) n++;
            if (options.check_registrar) n++;
            if (options.check_dates) n++;
            if (options.check_cf) n++;
            if (options.check_hold) n++;
            return n;
        }

        function isFailedResult(data, options) {
            // Chỉ coi là lỗi khi backend trả về lỗi thật sự (network / exception).
            // Không check được registrar / chưa đăng ký → KHÔNG tính lỗi.
            if (!data) return true;
            if (data.failed) return true;
            const reg = (data.registrar || "").toString().toLowerCase();
            const st = (data.status || "").toString().toLowerCase();
            if (reg.includes("lỗi") || st === "lỗi" || st.includes("lỗi backend")) return true;
            if (data.cf_add_status && data.cf_add_status.toString().toLowerCase().includes("lỗi call")) return true;
            return false;
        }

        function collectLegendKeysFromResult(data, options) {
            if (options.check_buy && data.buy_html) {
                const bh = data.buy_html;
                if (bh.includes("CÓ THỂ MUA")) seenLegendKeys.add("canBuy");
                else if (bh.includes("ĐÃ ĐĂNG KÝ")) seenLegendKeys.add("daDK");
                else if (bh.includes("CHƯA XÁC ĐỊNH")) seenLegendKeys.add("unknownBuy");
                else seenLegendKeys.add("cannotBuy");
            }
            if (options.check_hold && data.status) {
                const st = data.status;
                if (st.includes("Active / Không bị lock") || st.includes(">Active<")) seenLegendKeys.add("active");
                if (st.includes("serverHold")) seenLegendKeys.add("serverHold");
                if (st.includes("clientHold")) seenLegendKeys.add("clientHold");
                if (st.includes("Khóa Transfer")) seenLegendKeys.add("transferLock");
                if (st.includes("Đang chuyển Registrar")) seenLegendKeys.add("pendingTransfer");
                if (st.includes("Khóa Update") || st.includes("Khóa Delete")) seenLegendKeys.add("updateLock");
                if (st.includes("Redemption") || st.includes("Pending Delete")) seenLegendKeys.add("redemption");
                if (st.includes("Chưa đăng ký") || st.includes("Ẩn thông tin")) seenLegendKeys.add("chuaDK");
                if (/Grace|Pending (Restore|Create|Renew|Update)|Inactive/.test(st)) seenLegendKeys.add("gracePeriod");
                if (st.includes("Không thể đăng ký") || st.includes("Restricted by Registry Policy")) seenLegendKeys.add("restricted");
            }
            if (options.check_cf && data.cf_add_status) {
                const cf = data.cf_add_status;
                if (cf.includes("Sạch") && !cf.includes("Chưa ĐK") && !cf.includes("Đã nằm")) seenLegendKeys.add("cfSach");
                if (cf.includes("Sạch (Đã nằm trong CF khác)")) seenLegendKeys.add("cfSach");
                if (cf.includes("BANNED")) seenLegendKeys.add("cfBanned");
                if (cf.includes("Sạch (Chưa ĐK)")) seenLegendKeys.add("cfChuaDK");
                if (cf.includes("Đuôi TLD bị CF cấm")) seenLegendKeys.add("cfTldCam");
                if (cf.includes("Bị CF Chặn Add")) seenLegendKeys.add("cfChanAdd");
                if (cf.includes("Lỗi CF") || cf.includes("Không rõ") || cf.includes("Thiếu API")) seenLegendKeys.add("cfOther");
            }
        }

        function updateLegendVisibility() {
            const legendBox = document.getElementById('legendBox');
            if (seenLegendKeys.size === 0) {
                legendBox.classList.remove("show");
                return;
            }
            legendBox.classList.add("show");
            document.querySelectorAll(".legend-row").forEach(row => row.classList.remove("show"));
            document.querySelectorAll(".legend-group").forEach(g => g.classList.remove("show"));

            let hasBuy = false, hasDomain = false, hasCf = false;
            seenLegendKeys.forEach(key => {
                const row = document.querySelector(`.legend-row[data-key="${key}"]`);
                if (row) {
                    row.classList.add("show");
                    if (["canBuy","cannotBuy","daDK","unknownBuy"].includes(key)) hasBuy = true;
                    else if (["active","serverHold","clientHold","transferLock","pendingTransfer","updateLock","redemption","chuaDK","restricted","gracePeriod"].includes(key)) hasDomain = true;
                    else hasCf = true;
                }
            });
            if (hasBuy) document.getElementById("legendBuyGroup").classList.add("show");
            if (hasDomain) document.getElementById("legendDomainGroup").classList.add("show");
            if (hasCf) document.getElementById("legendCfGroup").classList.add("show");
        }

        async function sleep(ms) {
            return new Promise(r => setTimeout(r, ms));
        }

        async function startCheck(isRetry = false) {
            const btn = document.getElementById('btnCheck');
            const btnRetry = document.getElementById('btnRetry');
            await refreshAllowedOptions();
            const options = getOptions();
            const delay = Math.max(0, parseInt(document.getElementById('delayMs').value) || 500);
            let domains = [];

            if (isRetry) {
                domains = [...failedDomains];
                if (!domains.length) { alert("Không có domain lỗi để retry!"); return; }
            } else {
                const text = document.getElementById('domainList').value;
                const domainRegex = /(?:https?:\\/\\/)?(?:www\\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)/i;
                domains = text.replace(/\\r/g, "").split("\\n")
                    .map(line => {
                        const cleaned = line.trim().toLowerCase();
                        if (!cleaned) return null;
                        const firstToken = cleaned.split(/[\\s\\t,;|]+/)[0];
                        if (domainRegex.test(firstToken) && firstToken.includes(".")) {
                            const m = firstToken.match(domainRegex);
                            return m ? m[1] : null;
                        }
                        const m = cleaned.match(domainRegex);
                        return m ? m[1] : null;
                    })
                    .filter(d => d && d.includes(".") && d.length > 3);
                domains = [...new Set(domains)];
                if (!domains.length) { alert("Vui lòng nhập ít nhất 1 domain hợp lệ!"); return; }
                failedDomains = [];
                seenLegendKeys = new Set();
            }

            buildHeader(options);
            const tbody = document.getElementById('resultBody');
            if (!isRetry) tbody.innerHTML = '';

            btn.disabled = true;
            btnRetry.disabled = true;

            let completed = 0;
            const total = domains.length;
            const colspan = countVisibleCols(options) - 1;

            for (const domain of domains) {
                document.getElementById('progressText').innerHTML =
                    `<span class="progress-dot"></span> Đang xử lý ${completed + 1}/${total} — <b style="color:#93c5fd">${domain}</b>`;

                let row = document.getElementById(`row-${domain}`);
                if (!row) {
                    row = document.createElement('tr');
                    row.id = `row-${domain}`;
                    tbody.appendChild(row);
                }
                row.innerHTML = `<td class="domain-cell">${domain}</td><td colspan="${colspan}" class="skipped">Đang quét dữ liệu…</td>`;

                try {
                    const response = await fetch('/api/check', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF_TOKEN },
                        body: JSON.stringify({ domain, options })
                    });
                    if (response.status === 401 || response.status === 403) { window.location.href = '/login'; return; }
                    if (response.status === 429) { await sleep(5000); throw new Error("rate limited"); }
                    if (!response.ok) throw new Error("Server error");
                    const data = await response.json();

                    collectLegendKeysFromResult(data, options);

                    let registrarText = data.registrar || "";
                    // "Chưa đăng ký" đã có badge xanh từ backend → giữ nguyên
                    // Chỉ tô đỏ khi thật sự lỗi / không xác định
                    if (registrarText === "Không xác định" || registrarText === "Bỏ qua") {
                        registrarText = `<span class="error-cell">${registrarText}</span>`;
                    } else if (registrarText === "Không có dữ liệu") {
                        registrarText = `<span class="badge badge-success">Chưa đăng ký</span>`;
                    }

                    let datesText = "—";
                    if (data.created) {
                        datesText = `<span class="date-cell">${data.created}</span>`
                            + (data.expires ? `<div class="skipped">hết hạn ${data.expires}</div>` : "");
                    } else if ((data.status || "").includes("Chưa đăng ký")) {
                        datesText = '<span class="skipped">Chưa ĐK</span>';
                    }

                    let cells = `<td class="domain-cell">${domain}</td>`;
                    if (options.check_buy) cells += `<td class="buy-cell">${data.buy_html || ""}</td>`;
                    if (options.check_registrar) cells += `<td>${registrarText}</td>`;
                    if (options.check_dates) cells += `<td>${datesText}</td>`;
                    if (options.check_cf) cells += `<td>${data.cf_add_status || ""}</td>`;
                    if (options.check_hold) cells += `<td class="status-cell">${data.status || ""}</td>`;
                    row.innerHTML = cells;

                    if (isFailedResult(data, options)) {
                        if (!failedDomains.includes(domain)) failedDomains.push(domain);
                    } else {
                        failedDomains = failedDomains.filter(d => d !== domain);
                    }
                } catch (e) {
                    row.innerHTML = `
                        <td class="domain-cell">${domain}</td>
                        <td colspan="${colspan}" class="error-cell">Lỗi network / quá tải — thử lại sau</td>`;
                    if (!failedDomains.includes(domain)) failedDomains.push(domain);
                }

                completed++;
                updateLegendVisibility();
                if (completed < total && delay > 0) await sleep(delay);
            }

            document.getElementById('progressText').innerHTML =
                `✓ Hoàn thành ${completed}/${total} domain` +
                (failedDomains.length ? ` · <span style="color:#f87171">${failedDomains.length} lỗi</span>` : '');
            btn.disabled = false;
            btnRetry.disabled = failedDomains.length === 0;
            updateLegendVisibility();
        }

        // ================= TÍNH NĂNG MỚI: TABS / TRANSFER / ADMIN =================
        const IS_ADMIN = {{ 'true' if is_admin else 'false' }};
        const REGISTRARS = {{ registrars|tojson }};
        let RULES_SUMMARY = {{ rules_summary|tojson }};
        const NL = String.fromCharCode(10);
        const el = id => document.getElementById(id);

        function esc(s) {
            return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        }
        function fmtTime(iso) {
            if (!iso) return '—';
            const d = new Date(iso);
            return isNaN(d) ? '—' : d.toLocaleString('vi-VN');
        }
        function setMsg(id, text, ok) {
            const m = el(id);
            if (!m) return;
            m.textContent = text || '';
            m.className = 'msg ' + (text ? (ok ? 'ok' : 'err') : '');
        }

        // ---- tóm tắt tiêu chí cấm (động theo cấu hình admin) ----
        function renderRulesSummary() {
            el('rulesGrid').innerHTML = RULES_SUMMARY.map(r =>
                '<div class="rule-item"><strong>' + esc(r.name) + '</strong><span>' +
                r.lines.map(l => esc(l)).join('<br>') + '</span></div>').join('');
        }

        // ---- tabs ----
        const loaded = {};
        function showTab(name) {
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
            document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('show', p.id === 'tab-' + name));
            if (!IS_ADMIN) return;
            if (name === 'rules' && !loaded.rules) loadRules();
            if (name === 'checkopts') loadCheckOpts();
            if (name === 'gdfixed') loadGdFixed();
            if (name === 'gdtoken') loadGdToken();
            if (name === 'blocks' && !loaded.blocks) loadBlocks();
{% if is_admin %}
            if (name === 'keywords' && !loaded.keywords) loadKeywordsTab();
            if (name === 'notices' && !loaded.notices) loadNotices();
{% endif %}
            if (name === 'users' && !loaded.users) loadUsers();
        }

        // ---- parse danh sách domain (giống logic nhập ở tab Kiểm tra mua) ----
        function parseDomains(text) {
            const re = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
            const splitter = new RegExp('[^a-z0-9.:/-]+');
            const out = [], seen = new Set();
            text.split(NL).forEach(line => {
                const tok = line.trim().toLowerCase().split(splitter)[0] || '';
                let d = tok.replace(new RegExp('^[a-z]+://'), '').split('/')[0].split(':')[0];
                if (d.indexOf('www.') === 0) d = d.slice(4);
                d = d.replace(new RegExp('[.]+$'), '');
                if (d.length > 3 && re.test(d) && !seen.has(d)) { seen.add(d); out.push(d); }
            });
            return out;
        }

        // ---- TAB KIỂM TRA TRANSFER ----
        let tfFailed = [];
        async function startTransfer(isRetry) {
            const btn = el('btnTf'), btnRetry = el('btnTfRetry'), tbody = el('tfBody');
            let domains;
            if (isRetry) {
                domains = tfFailed.slice();
                if (!domains.length) { alert('Không có domain lỗi để retry!'); return; }
            } else {
                domains = parseDomains(el('tfList').value);
                if (!domains.length) { alert('Vui lòng nhập ít nhất 1 domain hợp lệ!'); return; }
                tfFailed = [];
                tbody.innerHTML = '';
            }
            const delay = Math.max(0, parseInt(el('tfDelay').value) || 0);
            btn.disabled = true; btnRetry.disabled = true;
            let completed = 0;
            const total = domains.length;
            for (const domain of domains) {
                el('tfProgress').innerHTML = '<span class="progress-dot"></span> Đang xử lý ' + (completed + 1) + '/' + total +
                    ' — <b style="color:#93c5fd">' + esc(domain) + '</b>';
                let row = el('tf-' + domain);
                if (!row) { row = document.createElement('tr'); row.id = 'tf-' + domain; tbody.appendChild(row); }
                row.innerHTML = '<td class="domain-cell">' + esc(domain) + '</td><td colspan="5" class="skipped">Đang quét dữ liệu…</td>';
                try {
                    const r = await fetch('/api/transfer-check', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF_TOKEN },
                        body: JSON.stringify({ domain })
                    });
                    if (r.status === 401 || r.status === 403) { window.location.href = '/login'; return; }
                    if (r.status === 429) { await sleep(5000); throw new Error('rate limited'); }
                    if (!r.ok) throw new Error('Server error');
                    const d = await r.json();
                    const dates = d.created
                        ? '<span class="date-cell">' + esc(d.created) + '</span>' + (d.expires ? '<div class="skipped">hết hạn ' + esc(d.expires) + '</div>' : '')
                        : '—';
                    const age = d.age_days != null ? '<span class="date-cell">' + d.age_days + ' ngày</span>' : '—';
                    row.innerHTML = '<td class="domain-cell">' + esc(domain) + '</td>' +
                        '<td class="buy-cell">' + (d.result_html || '') + '</td>' +
                        '<td>' + dates + '</td><td>' + age + '</td>' +
                        '<td>' + (d.registrar || '') + '</td>' +
                        '<td class="status-cell">' + (d.status || '') + '</td>';
                    if (d.failed) { if (!tfFailed.includes(domain)) tfFailed.push(domain); }
                    else tfFailed = tfFailed.filter(x => x !== domain);
                } catch (e) {
                    row.innerHTML = '<td class="domain-cell">' + esc(domain) + '</td><td colspan="5" class="error-cell">Lỗi network / quá tải — thử lại sau</td>';
                    if (!tfFailed.includes(domain)) tfFailed.push(domain);
                }
                completed++;
                if (completed < total && delay > 0) await sleep(delay);
            }
            el('tfProgress').innerHTML = '✓ Hoàn thành ' + completed + '/' + total + ' domain' +
                (tfFailed.length ? ' · <span style="color:#f87171">' + tfFailed.length + ' lỗi</span>' : '');
            btn.disabled = false;
            btnRetry.disabled = tfFailed.length === 0;
        }

        // ---- TAB GIÁ GODADDY (API) ----
        let gdFailed = [];
        async function startPrice(isRetry) {
            const btn = el('btnGd'), btnRetry = el('btnGdRetry'), tbody = el('gdBody');
            let domains;
            if (isRetry) {
                domains = gdFailed.slice();
                if (!domains.length) { alert('Không có domain lỗi để retry!'); return; }
            } else {
                domains = parseDomains(el('gdList').value);
                if (!domains.length) { alert('Vui lòng nhập ít nhất 1 domain hợp lệ!'); return; }
                gdFailed = [];
                tbody.innerHTML = '';
            }
            const delay = Math.max(0, parseInt(el('gdDelay').value) || 0);
            btn.disabled = true; btnRetry.disabled = true;
            let completed = 0, needTok = null;
            const total = domains.length;
            for (const domain of domains) {
                el('gdProgress').innerHTML = '<span class="progress-dot"></span> Đang xử lý ' + (completed + 1) + '/' + total +
                    ' — <b style="color:#93c5fd">' + esc(domain) + '</b>';
                let row = el('gd-' + domain);
                if (!row) { row = document.createElement('tr'); row.id = 'gd-' + domain; tbody.appendChild(row); }
                row.innerHTML = '<td class="domain-cell">' + esc(domain) + '</td><td colspan="4" class="skipped">Đang lấy giá…</td>';
                try {
                    const r = await fetch('/api/price-check', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF_TOKEN },
                        body: JSON.stringify({ domain })
                    });
                    if (r.status === 401 || r.status === 403) { window.location.href = '/login'; return; }
                    if (r.status === 429) { await sleep(5000); throw new Error('rate limited'); }
                    if (!r.ok) throw new Error('Server error');
                    const d = await r.json();
                    row.innerHTML = '<td class="domain-cell">' + esc(domain) + '</td>' +
                        '<td class="buy-cell">' + (d.result_html || '') + '</td>' +
                        '<td>' + (d.price_usd ? esc(d.price_usd) : '—') + '</td>' +
                        '<td>' + (d.price_vat ? esc(d.price_vat) : '—') + '</td>' +
                        '<td><b>' + (d.price_vnd ? esc(d.price_vnd) : '—') + '</b></td>';
                    if (d.failed) { if (!gdFailed.includes(domain)) gdFailed.push(domain); }
                    else gdFailed = gdFailed.filter(x => x !== domain);
                    if (d.need_token) needTok = d;
                } catch (e) {
                    row.innerHTML = '<td class="domain-cell">' + esc(domain) + '</td><td colspan="4" class="error-cell">Lỗi network / quá tải — thử lại sau</td>';
                    if (!gdFailed.includes(domain)) gdFailed.push(domain);
                }
                completed++;
                if (needTok) break;      // token đang bị giới hạn / lỗi: các domain còn lại cũng sẽ lỗi → dừng, chờ người dùng xử lý token
                if (completed < total && delay > 0) await sleep(delay);
            }
            if (needTok) {
                domains.slice(completed).forEach(function(dm) {
                    let r2 = el('gd-' + dm);
                    if (!r2) { r2 = document.createElement('tr'); r2.id = 'gd-' + dm; tbody.appendChild(r2); }
                    r2.innerHTML = '<td class="domain-cell">' + esc(dm) + '</td><td colspan="4" class="skipped">Chưa kiểm tra — cần xử lý token GoDaddy, sau đó bấm "Retry lỗi"</td>';
                    if (!gdFailed.includes(dm)) gdFailed.push(dm);
                });
                el('gdProgress').innerHTML = '⚠ Đã dừng ở ' + completed + '/' + total + ' domain vì token GoDaddy bị giới hạn / lỗi' +
                    ' · <span style="color:#f87171">' + gdFailed.length + ' chưa xong</span>';
            } else {
                el('gdProgress').innerHTML = '✓ Hoàn thành ' + completed + '/' + total + ' domain' +
                    (gdFailed.length ? ' · <span style="color:#f87171">' + gdFailed.length + ' lỗi</span>' : '');
            }
            btn.disabled = false;
            btnRetry.disabled = gdFailed.length === 0;
            if (needTok) promptGdToken(needTok);
        }

        // ---- TOKEN API GODADDY: popup chọn token hệ thống / cá nhân (user thường) ----
        let GD_STATE = { mode: 'system', has_personal: false, masked: '' };
        let gdRetryAfterSave = false;
        function updateGdStatus() {
            const s = el('gdTokenStatus');
            if (!s) return;
            s.textContent = GD_STATE.mode === 'personal'
                ? '🔑 Đang dùng token cá nhân (' + (GD_STATE.masked || '') + ')'
                : '🔑 Đang dùng token hệ thống';
        }
        async function loadGdState() {
            if (IS_ADMIN) return;
            try { GD_STATE = await adminApi('/api/gd-token'); updateGdStatus(); } catch (e) { /* bỏ qua */ }
        }
        function gdReasonText(d) {
            const personal = d.token_mode === 'personal';
            if (d.state === 'ratelimit') return personal
                ? 'Token cá nhân của bạn đang bị GoDaddy giới hạn tốc độ (khoảng 60 lượt/phút). Đợi khoảng 1 phút rồi bấm "Retry lỗi", hoặc đổi sang token khác.'
                : 'GoDaddy đang giới hạn tốc độ vì quá nhiều người cùng kiểm tra bằng token hệ thống. Bạn có thể đợi một lát rồi bấm "Retry lỗi", hoặc dùng token cá nhân của mình để không bị ảnh hưởng.';
            if (d.state === 'auth') return personal
                ? 'Token cá nhân của bạn không hợp lệ, đã bị thu hồi hoặc thiếu quyền domains.domain:read. Hãy nhập lại token đúng.'
                : 'Token hệ thống đang lỗi hoặc đã hết hạn. Hãy dùng token cá nhân của bạn trong lúc chờ admin xử lý.';
            return 'Hệ thống chưa có token GoDaddy. Hãy nhập token cá nhân của bạn để tiếp tục kiểm tra giá.';
        }
        function promptGdToken(d) {
            if (IS_ADMIN) {
                if (confirm('Token GoDaddy hệ thống đang bị giới hạn / lỗi. Mở tab "API GoDaddy" để đổi token?')) showTab('gdtoken');
                return;
            }
            openGdToken(gdReasonText(d), true);
        }
        function openGdToken(reason, retryAfter) {
            if (IS_ADMIN || !el('gdTokenModal')) return;
            gdRetryAfterSave = !!retryAfter;
            const box = el('gdTokenReason');
            box.style.display = reason ? '' : 'none';
            box.textContent = reason || '';
            // gặp lỗi → gợi ý sẵn "token cá nhân"; mở thủ công → hiện lựa chọn đang dùng
            const mode = reason ? 'personal' : GD_STATE.mode;
            document.querySelectorAll('input[name=gdMode]').forEach(function(r) { r.checked = r.value === mode; });
            el('gdTokenInput').value = '';
            el('gdSavedHint').textContent = GD_STATE.has_personal
                ? 'Đã lưu token cá nhân ' + GD_STATE.masked + '. Để trống ô trên để giữ token này, hoặc dán token mới để thay.'
                : '';
            setMsg('gdTokenMsg', '');
            syncGdMode();
            el('gdTokenModal').classList.add('show');
        }
        function closeGdToken() { el('gdTokenModal').classList.remove('show'); }
        function syncGdMode() {
            const sel = document.querySelector('input[name=gdMode]:checked');
            const show = (sel && sel.value === 'personal') ? '' : 'none';
            el('gdPersonalBox').style.display = show;
            el('gdStepsBox').style.display = show;
        }
        async function saveGdToken() {
            const sel = document.querySelector('input[name=gdMode]:checked');
            if (!sel) { setMsg('gdTokenMsg', 'Hãy chọn 1 trong 2 lựa chọn', false); return; }
            const mode = sel.value, token = el('gdTokenInput').value.trim();
            if (mode === 'personal' && !token && !GD_STATE.has_personal) {
                setMsg('gdTokenMsg', 'Hãy dán token cá nhân vào ô nhập', false); return;
            }
            const b = el('btnGdTokenSave');
            b.disabled = true;
            setMsg('gdTokenMsg', mode === 'personal' && token ? 'Đang kiểm tra token với GoDaddy…' : 'Đang lưu…', true);
            try {
                const body = { mode: mode };
                if (mode === 'personal' && token) body.token = token;
                const d = await adminApi('/api/gd-token', body);
                GD_STATE = d;
                updateGdStatus();
                closeGdToken();
                el('gdTokenInput').value = '';
                if (d.warning) alert(d.warning);
                if (gdRetryAfterSave && gdFailed.length) { gdRetryAfterSave = false; startPrice(true); }
            } catch (e) { setMsg('gdTokenMsg', e.message, false); }
            finally { b.disabled = false; }
        }

        // ---- ADMIN: helper gọi API ----
        async function adminApi(url, body, method) {
            const opt = { method: method || (body === undefined ? 'GET' : 'POST'), headers: { 'X-CSRF-Token': CSRF_TOKEN } };
            if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
            const r = await fetch(url, opt);
            if (r.status === 401) { window.location.href = '/login'; throw new Error('Phiên đã hết hạn'); }
            let data = {};
            try { data = await r.json(); } catch (e) { /* ignore */ }
            if (!r.ok) throw new Error(data.error || ('Lỗi ' + r.status));
            return data;
        }

        // ---- ADMIN: cài đặt kiểm tra cho tất cả user ----
        async function loadCheckOpts() {
            setMsg('aoMsg', '');
            try {
                const d = await adminApi('/api/admin/check-options');
                el('aoList').innerHTML = CHECK_OPT_DEFS.map(function(x) {
                    const id = 'ao_' + x[0];
                    return '<div class="settings-item"><input type="checkbox" id="' + id + '"' +
                        (d.options[x[0]] !== false ? ' checked' : '') + '><label for="' + id + '">' + esc(x[1]) + '</label></div>';
                }).join('');
            } catch (e) { setMsg('aoMsg', e.message, false); }
        }
        async function saveCheckOpts() {
            const body = {};
            CHECK_OPT_DEFS.forEach(function(x) { const b = el('ao_' + x[0]); body[x[0]] = !!(b && b.checked); });
            try {
                const d = await adminApi('/api/admin/check-options', { options: body });
                ALLOWED_OPTIONS = d.options;
                applyAllowedOptions();
                setMsg('aoMsg', 'Đã lưu — áp dụng cho tất cả user', true);
            } catch (e) { setMsg('aoMsg', e.message, false); }
        }

        // ---- ADMIN: token API GoDaddy hệ thống ----
        async function loadGdToken() {
            setMsg('gtMsg', '');
            try {
                const d = await adminApi('/api/admin/gd-token');
                el('gtInput').value = d.token || '';
                let src = d.source === 'db'
                    ? 'Đang dùng giá trị lưu trên giao diện (ghi đè biến môi trường)'
                    : d.source === 'env'
                        ? 'Đang dùng biến môi trường GODADDY_PAT (chưa đặt trên giao diện)'
                        : 'Chưa có token hệ thống nào, người dùng sẽ bị yêu cầu nhập token cá nhân';
                if (d.updated_at && d.source === 'db') src += ' · cập nhật ' + fmtTime(d.updated_at) + (d.updated_by ? ' bởi ' + d.updated_by : '');
                if (d.personal_users) src += ' · ' + d.personal_users + ' tài khoản đang dùng token cá nhân';
                el('gtSource').textContent = src;
                el('btnGtClear').disabled = d.source !== 'db';
            } catch (e) { setMsg('gtMsg', e.message, false); }
        }
        async function saveGdTokenAdmin(clear) {
            const val = clear ? '' : el('gtInput').value;
            if (!clear && !val.trim()) { setMsg('gtMsg', 'Chưa nhập token (muốn xóa thì bấm nút "Xóa")', false); return; }
            if (clear && !confirm('Xóa token đã lưu trên giao diện và quay về biến môi trường GODADDY_PAT?')) return;
            setMsg('gtMsg', clear ? 'Đang xóa…' : 'Đang kiểm tra token với GoDaddy…', true);
            try {
                const d = await adminApi('/api/admin/gd-token', { token: val });
                setMsg('gtMsg', clear ? 'Đã xóa — quay về biến môi trường' : ('Đã lưu — áp dụng ngay' + (d.note ? ' · ' + d.note : '')), true);
                loadGdToken();
            } catch (e) { setMsg('gtMsg', e.message, false); }
        }

        // ---- ADMIN: giá cố định GoDaddy theo đuôi ----
        async function loadGdFixed() {
            setMsg('gfMsg', '');
            try {
                const d = await adminApi('/api/admin/gd-prices');
                el('gfInput').value = d.text || '';
            } catch (e) { setMsg('gfMsg', e.message, false); }
        }
        async function saveGdFixed() {
            try {
                const d = await adminApi('/api/admin/gd-prices', { text: el('gfInput').value });
                el('gfInput').value = d.text || '';
                setMsg('gfMsg', 'Đã lưu ' + d.count + ' đuôi — áp dụng ngay cho tab giá GoDaddy', true);
            } catch (e) { setMsg('gfMsg', e.message, false); }
        }

        // ---- ADMIN: mật khẩu ngẫu nhiên 8 ký tự ----
        function randInt(n) {
            const a = new Uint32Array(1);
            const lim = Math.floor(4294967296 / n) * n;
            do { crypto.getRandomValues(a); } while (a[0] >= lim);
            return a[0] % n;
        }
        function randomPassword() {
            const U = 'ABCDEFGHJKLMNPQRSTUVWXYZ', L = 'abcdefghijkmnpqrstuvwxyz', D = '23456789';
            const all = U + L + D;
            const pick = s => s[randInt(s.length)];
            const c = [pick(U), pick(L), pick(D)];
            while (c.length < 8) c.push(pick(all));
            for (let i = c.length - 1; i > 0; i--) { const j = randInt(i + 1); const t = c[i]; c[i] = c[j]; c[j] = t; }
            return c.join('');
        }

        // ---- ADMIN: đuôi cấm / cho phép ----
        let RULES_DATA = null;
        async function loadRules() {
            try {
                const data = await adminApi('/api/admin/rules');
                RULES_DATA = data.rules;
                loaded.rules = true;
                renderRulesEditor();
            } catch (e) {
                el('rulesEditor').innerHTML = '<div class="error-cell">' + esc(e.message) + '</div>';
            }
        }
        function renderRulesEditor() {
            el('rulesEditor').innerHTML = REGISTRARS.map(reg => {
                const r = RULES_DATA[reg] || { banned: [], allowed: [], keywords: [] };
                return '<div class="reg-card" data-reg="' + esc(reg) + '"><h4>' + esc(reg) + '</h4>' +
                    '<div class="form-group"><label>⛔ Đuôi bị cấm</label><textarea class="field field-mono" data-f="banned" placeholder=".ch .li .cn">' + esc(r.banned.join(NL)) + '</textarea></div>' +
                    '<div class="form-group"><label>✅ Đuôi cho phép đặc biệt</label><textarea class="field field-mono" data-f="allowed" placeholder="*.uk">' + esc(r.allowed.join(NL)) + '</textarea></div>' +
                    '<div class="form-group"><label>🔎 Cấm theo từ khóa (đuôi:từ khóa)</label><textarea class="field field-mono" data-f="keywords" placeholder=".in:india">' + esc(r.keywords.join(NL)) + '</textarea></div>' +
                    '<div class="action-bar" style="margin-top:6px">' +
                    '<button class="btn-primary btn-sm" data-act="save">Lưu</button>' +
                    '<button class="btn-secondary btn-sm" data-act="reset">Khôi phục mặc định</button></div>' +
                    '<div class="msg" data-msg></div></div>';
            }).join('');
        }
        async function ruleAction(card, act) {
            const reg = card.dataset.reg, msg = card.querySelector('[data-msg]');
            const setM = (t, ok) => { msg.textContent = t; msg.className = 'msg ' + (ok ? 'ok' : 'err'); };
            try {
                let data;
                if (act === 'reset') {
                    if (!confirm('Khôi phục quy tắc mặc định cho ' + reg + '?')) return;
                    data = await adminApi('/api/admin/rules/reset', { registrar: reg });
                } else {
                    const body = { registrar: reg };
                    card.querySelectorAll('textarea[data-f]').forEach(t => { body[t.dataset.f] = t.value; });
                    data = await adminApi('/api/admin/rules/save', body);
                }
                RULES_DATA[reg] = data.rule;
                RULES_SUMMARY = data.summary;
                renderRulesSummary();
                card.querySelectorAll('textarea[data-f]').forEach(t => { t.value = (data.rule[t.dataset.f] || []).join(NL); });
                setM(act === 'reset' ? 'Đã khôi phục mặc định' : 'Đã lưu', true);
            } catch (e) { setM(e.message, false); }
        }

        // ---- ADMIN: domain cấm ----
        function initBlockChips() {
            el('blkRegs').innerHTML = REGISTRARS.map(r =>
                '<label class="check-chip"><input type="checkbox" class="blk-reg" value="' + esc(r) + '"> ' + esc(r) + '</label>').join('') +
                '<label class="check-chip"><input type="checkbox" id="blkAll"> <b>Chọn tất cả</b></label>';
            el('blkAll').addEventListener('change', e => {
                document.querySelectorAll('.blk-reg').forEach(c => { c.checked = e.target.checked; });
            });
        }
        async function loadBlocks() {
            try {
                const q = el('blkSearch').value.trim();
                const data = await adminApi('/api/admin/blocks?q=' + encodeURIComponent(q));
                loaded.blocks = true;
                el('blkCount').textContent = data.total + ' domain trong danh sách' + (data.total > data.items.length ? ' (hiển thị ' + data.items.length + ' mới nhất — dùng ô tìm kiếm để lọc)' : '');
                el('blkBody').innerHTML = data.items.length ? data.items.map(it =>
                    '<tr><td class="domain-cell">' + esc(it.domain) + '</td><td>' +
                    it.registrars.map(r => '<span class="tag-x">' + esc(r) + '<button title="Bỏ cấm tại ' + esc(r) + '" data-d="' + esc(it.domain) + '" data-r="' + esc(r) + '">×</button></span>').join('') +
                    '</td><td>' + esc(it.added_by || '—') + '</td><td class="date-cell">' + esc(fmtTime(it.created_at)) + '</td>' +
                    '<td><button class="btn-danger btn-sm" data-d="' + esc(it.domain) + '">Xóa</button></td></tr>').join('')
                    : '<tr><td colspan="5" class="skipped">Danh sách trống</td></tr>';
            } catch (e) {
                el('blkBody').innerHTML = '<tr><td colspan="5" class="error-cell">' + esc(e.message) + '</td></tr>';
            }
        }
        async function addBlocks() {
            const regs = Array.from(document.querySelectorAll('.blk-reg')).filter(c => c.checked).map(c => c.value);
            if (!regs.length) { setMsg('blkMsg', 'Hãy chọn ít nhất 1 nhà cung cấp', false); return; }
            try {
                const data = await adminApi('/api/admin/blocks/add', { domains: el('blkInput').value, registrars: regs });
                setMsg('blkMsg', 'Đã thêm / cập nhật ' + data.count + ' domain', true);
                el('blkInput').value = '';
                loadBlocks();
            } catch (e) { setMsg('blkMsg', e.message, false); }
        }

        // ---- ADMIN: tài khoản ----
        async function loadUsers() {
            try {
                const data = await adminApi('/api/admin/users');
                loaded.users = true;
                el('pwWarn').style.display = data.users.some(u => u.username === 'admin' && u.default_pw) ? 'flex' : 'none';
                el('userBody').innerHTML = data.users.map(u => {
                    const role = u.role === 'admin' ? '<span class="badge badge-info">ADMIN</span>' : '<span class="badge badge-muted">USER</span>';
                    const actions = u.source === 'env'
                        ? '<span class="skipped">cấu hình APP_USERS (chỉ đọc)</span>'
                        : '<button class="btn-secondary btn-sm" data-edit="' + esc(u.username) + '">✎ Sửa</button> ' +
                          (u.role === 'admin' ? '' : '<button class="btn-danger btn-sm" data-del="' + esc(u.username) + '">Xóa</button>');
                    return '<tr><td class="domain-cell">' + esc(u.username) + '</td><td>' + role + '</td><td class="date-cell">' +
                        esc(fmtTime(u.created_at)) + '</td><td class="date-cell">' + esc(fmtTime(u.updated_at)) + '</td><td>' + actions + '</td></tr>';
                }).join('');
            } catch (e) {
                el('userBody').innerHTML = '<tr><td colspan="5" class="error-cell">' + esc(e.message) + '</td></tr>';
            }
        }
        async function createUser() {
            try {
                await adminApi('/api/admin/users/create', { username: el('nuName').value, password: el('nuPass').value });
                setMsg('nuMsg', 'Đã tạo tài khoản "' + el('nuName').value.trim() + '" — mật khẩu: ' + el('nuPass').value + ' (hãy sao chép ngay)', true);
                el('nuName').value = ''; el('nuPass').value = '';
                loadUsers();
            } catch (e) { setMsg('nuMsg', e.message, false); }
        }
        const userModal = IS_ADMIN ? el('userModal') : null;
        function openUserModal(name) {
            el('euOld').value = name; el('euName').value = name; el('euPass').value = ''; setMsg('euMsg', '');
            el('euName').disabled = (name === 'admin');
            userModal.classList.add('show');
        }
        function closeUserModal() { userModal.classList.remove('show'); }
        async function saveUser() {
            try {
                await adminApi('/api/admin/users/update', {
                    username: el('euOld').value, new_username: el('euName').value, password: el('euPass').value
                });
                closeUserModal();
                loadUsers();
            } catch (e) { setMsg('euMsg', e.message, false); }
        }
        async function deleteUser(name) {
            if (!confirm('Xóa tài khoản "' + name + '"? Người dùng sẽ bị đăng xuất.')) return;
            try { await adminApi('/api/admin/users/delete', { username: name }); loadUsers(); }
            catch (e) { alert(e.message); }
        }

        // ---- khởi tạo ----
        document.querySelectorAll('.tab-btn').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
        renderRulesSummary();
        if (!IS_ADMIN) {
            document.querySelectorAll('input[name=gdMode]').forEach(function(r) { r.addEventListener('change', syncGdMode); });
            el('btnGdTokenSave').addEventListener('click', saveGdToken);
            loadGdState();
        }
        if (IS_ADMIN) {
            initBlockChips();
            el('btnAoSave').addEventListener('click', saveCheckOpts);
            el('btnGfSave').addEventListener('click', saveGdFixed);
            el('btnGtSave').addEventListener('click', function() { saveGdTokenAdmin(false); });
            el('btnGtClear').addEventListener('click', function() { saveGdTokenAdmin(true); });
            el('btnGtReload').addEventListener('click', loadGdToken);
            el('btnGtToggle').addEventListener('click', function() {
                const i = el('gtInput'); i.type = i.type === 'password' ? 'text' : 'password';
            });
            el('btnGtCopy').addEventListener('click', async function() {
                try { await navigator.clipboard.writeText(el('gtInput').value); setMsg('gtMsg', 'Đã sao chép token', true); }
                catch (e) { setMsg('gtMsg', 'Trình duyệt không cho sao chép — hãy bấm 👁 rồi copy thủ công', false); }
            });
            el('btnGfReload').addEventListener('click', loadGdFixed);
            el('rulesEditor').addEventListener('click', e => {
                const b = e.target.closest('button[data-act]');
                if (b) ruleAction(b.closest('.reg-card'), b.dataset.act);
            });
            el('btnBlkAdd').addEventListener('click', addBlocks);
            el('btnBlkReload').addEventListener('click', loadBlocks);
            let blkTimer = null;
            el('blkSearch').addEventListener('input', () => { clearTimeout(blkTimer); blkTimer = setTimeout(loadBlocks, 300); });
            el('blkBody').addEventListener('click', async e => {
                const b = e.target.closest('button[data-d]');
                if (!b) return;
                const d = b.dataset.d, r = b.dataset.r;
                if (!r && !confirm('Xóa "' + d + '" khỏi danh sách cấm?')) return;
                try { await adminApi('/api/admin/blocks/remove', r ? { domain: d, registrar: r } : { domain: d }); loadBlocks(); }
                catch (err) { alert(err.message); }
            });
            el('btnNuRand').addEventListener('click', () => { el('nuPass').value = randomPassword(); });
            el('btnEuRand').addEventListener('click', () => { el('euPass').value = randomPassword(); });
            el('btnCreateUser').addEventListener('click', createUser);
            el('btnEuSave').addEventListener('click', saveUser);
            el('userModalClose').addEventListener('click', closeUserModal);
            userModal.addEventListener('click', e => { if (e.target === userModal) closeUserModal(); });
            el('userBody').addEventListener('click', e => {
                const ed = e.target.closest('button[data-edit]');
                if (ed) openUserModal(ed.dataset.edit);
                const dl = e.target.closest('button[data-del]');
                if (dl) deleteUser(dl.dataset.del);
            });
        }
    </script>

    <script>
        // ================= POPUP THÔNG BÁO TỪ ADMIN =================
        // Nội dung lấy từ /api/notifications/active (không hard-code). Mở lại = reset đếm ngược về 5s.
        (function () {
            const overlay = document.getElementById('noticeOverlay');
            if (!overlay) return;
            const titleEl = document.getElementById('noticeTitle'), bodyEl = document.getElementById('noticeBody');
            const countEl = document.getElementById('noticeCount'), closeBtn = document.getElementById('noticeClose');
            const TOTAL_MS = 5000, DEFAULT_TITLE = 'Thông báo từ admin';
            let timer = null, deadline = 0, leftMs = 0, isOpen = false, lastFocus = null;

            function stopTimer() { if (timer !== null) { clearInterval(timer); timer = null; } }
            function secondsLeft() { return Math.max(0, Math.ceil((deadline - Date.now()) / 1000)); }
            function render() { countEl.textContent = 'Tự động đóng sau ' + secondsLeft() + 's'; }
            function startTimer() {
                stopTimer();
                deadline = Date.now() + leftMs;
                render();
                timer = setInterval(function () {
                    if (Date.now() >= deadline) { closePopup(); return; }
                    render();
                }, 200);
            }
            function closePopup() {
                stopTimer();
                if (!isOpen) return;
                isOpen = false;
                overlay.classList.remove('show');
                overlay.setAttribute('aria-hidden', 'true');
                if (lastFocus && document.contains(lastFocus) && lastFocus.focus) { try { lastFocus.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
                lastFocus = null;
            }
            function showPopup(title, content) {
                stopTimer();                                   // mở lại khi đang mở → không để timer cũ chạy chồng
                if (!isOpen) lastFocus = document.activeElement;
                titleEl.textContent = title || DEFAULT_TITLE;
                bodyEl.textContent = content || '';           // textContent: nội dung admin không bao giờ được chạy như HTML
                bodyEl.scrollTop = 0;
                isOpen = true;
                overlay.classList.add('show');
                overlay.setAttribute('aria-hidden', 'false');
                leftMs = TOTAL_MS;                             // reset đếm ngược mỗi lần mở
                if (document.hidden) { countEl.textContent = 'Tự động đóng sau ' + (TOTAL_MS / 1000) + 's'; } else { startTimer(); }
                try { closeBtn.focus({ preventScroll: true }); } catch (e) { /* ignore */ }
            }

            closeBtn.addEventListener('click', closePopup);
            overlay.addEventListener('click', function (e) { if (e.target === overlay) closePopup(); });
            document.addEventListener('keydown', function (e) {
                if (!isOpen) return;
                if (e.key === 'Escape') { closePopup(); }
                else if (e.key === 'Tab') { e.preventDefault(); closeBtn.focus(); }   // giữ focus trong popup
            });
            // Tab bị ẩn → tạm dừng đếm ngược để user kịp đọc khi quay lại
            document.addEventListener('visibilitychange', function () {
                if (!isOpen) return;
                if (document.hidden) { leftMs = Math.max(0, deadline - Date.now()); stopTimer(); } else { startTimer(); }
            });
            window.addEventListener('pagehide', stopTimer);
            window.showNoticePopup = showPopup;                // dùng lại cho nút Preview của admin

            fetch('/api/notifications/active', { credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' } })
                .then(function (r) { return r.ok ? r.json() : null; })
                .then(function (j) { if (j && j.success && j.data && j.data.content) showPopup(j.data.title, j.data.content); })
                .catch(function () { /* lỗi mạng/API: không hiện popup, không ảnh hưởng trang */ });
        })();
    </script>
{% if is_admin %}
    <script>
        // ================= ADMIN: CẤM KEYWORD THEO NHÀ CUNG CẤP + QUẢN LÝ THÔNG BÁO =================
        function toast(text, ok) {
            const box = el('toastBox');
            if (!box) return;
            const t = document.createElement('div');
            t.className = 'toast ' + (ok ? 'ok' : 'err');
            t.textContent = text;
            box.appendChild(t);
            setTimeout(function () { t.remove(); }, ok ? 3000 : 5000);
        }

        // ---- Cấm keyword ----
        let kwProvider = REGISTRARS[0], kwProvList = [], kwItems = [], kwReq = 0, kwEditId = null, kwAdding = false;
        const kwModal = el('kwModal');
        const kwUrl = p => '/api/admin/providers/' + encodeURIComponent(p) + '/banned-keywords';

        function renderKwProviders() {
            const byName = {};
            kwProvList.forEach(p => { byName[p.name] = p; });
            el('kwProviders').innerHTML = REGISTRARS.map(name => {
                const p = byName[name] || { total: 0, active: 0 };
                return '<button type="button" class="kw-prov' + (name === kwProvider ? ' active' : '') + '" data-p="' + esc(name) + '">' +
                    esc(name) + ' <span class="kw-count" title="đang cấm / tổng số keyword">' + p.active + '/' + p.total + '</span></button>';
            }).join('');
        }
        async function loadKwProviders() {
            try { kwProvList = (await adminApi('/api/admin/providers')).data || []; }
            catch (e) { toast(e.message, false); }
            renderKwProviders();
        }
        async function loadKeywords() {
            const req = ++kwReq, body = el('kwBody');
            try {
                const q = el('kwSearch').value.trim();
                const d = (await adminApi(kwUrl(kwProvider) + (q ? '?q=' + encodeURIComponent(q) : ''))).data;
                if (req !== kwReq) return;                      // đã đổi nhà cung cấp / từ khóa tìm → bỏ kết quả cũ
                kwItems = d.items;
                el('kwCount').textContent = d.total + ' keyword tại ' + kwProvider +
                    (d.total > d.items.length ? ' (hiển thị ' + d.items.length + ' mới nhất — dùng ô tìm kiếm để lọc)' : '');
                body.innerHTML = d.items.length ? d.items.map(it => {
                    const on = it.status === 'active';
                    return '<tr><td class="domain-cell">' + esc(it.keyword) + '</td><td>' +
                        (on ? '<span class="badge badge-danger">ĐANG CẤM</span>' : '<span class="badge badge-muted">TẠM TẮT</span>') +
                        '</td><td>' + esc(it.created_by || '—') + '</td><td class="date-cell">' + esc(fmtTime(it.updated_at)) +
                        '</td><td><div class="row-actions">' +
                        '<button class="btn-secondary btn-sm" data-kact="toggle" data-id="' + esc(it.id) + '">' + (on ? 'Tạm tắt' : 'Bật lại') + '</button>' +
                        '<button class="btn-secondary btn-sm" data-kact="edit" data-id="' + esc(it.id) + '">✎ Sửa</button>' +
                        '<button class="btn-danger btn-sm" data-kact="del" data-id="' + esc(it.id) + '">Xóa</button></div></td></tr>';
                }).join('') : '<tr><td colspan="5" class="skipped">' +
                    (q ? 'Không có keyword nào khớp' : 'Chưa có keyword cấm nào cho ' + esc(kwProvider)) + '</td></tr>';
            } catch (e) {
                if (req !== kwReq) return;
                kwItems = [];
                el('kwCount').textContent = '';
                body.innerHTML = '<tr><td colspan="5" class="error-cell">' + esc(e.message) + '</td></tr>';
            }
        }
        function reloadKeywords() { return Promise.all([loadKwProviders(), loadKeywords()]); }
        async function loadKeywordsTab() {
            loaded.keywords = true;
            await reloadKeywords();
        }
        function selectKwProvider(name) {
            if (!REGISTRARS.includes(name) || name === kwProvider) return;
            kwProvider = name;
            el('kwProviderSel').value = name;
            el('kwSearch').value = '';
            setMsg('kwMsg', '');
            renderKwProviders();
            loadKeywords();
        }
        async function addKeyword(ev) {
            ev.preventDefault();
            if (kwAdding) return;
            const kw = el('kwInput').value.trim();
            if (!kw) { setMsg('kwMsg', 'Keyword không được để trống', false); el('kwInput').focus(); return; }
            kwAdding = true; el('btnKwAdd').disabled = true;
            try {
                const prov = kwProvider;
                await adminApi(kwUrl(prov), { keyword: kw, status: el('kwStatusSel').value });
                setMsg('kwMsg', 'Đã thêm keyword "' + kw + '" cho ' + prov, true);
                toast('Đã thêm keyword cho ' + prov, true);
                el('kwInput').value = '';
                await reloadKeywords();
            } catch (e) {
                setMsg('kwMsg', e.message, false);
                toast(e.message, false);
            } finally {
                kwAdding = false; el('btnKwAdd').disabled = false; el('kwInput').focus();
            }
        }
        function openKwModal(id) {
            const it = kwItems.find(x => x.id === id);
            if (!it) return;
            kwEditId = id;
            el('kwEditProv').textContent = kwProvider;
            el('kwEditInput').value = it.keyword;
            el('kwEditStatus').value = it.status;
            setMsg('kwEditMsg', '');
            kwModal.classList.add('show');
            el('kwEditInput').focus();
        }
        function closeKwModal() { kwModal.classList.remove('show'); kwEditId = null; }
        async function saveKwEdit() {
            if (!kwEditId) return;
            const kw = el('kwEditInput').value.trim();
            if (!kw) { setMsg('kwEditMsg', 'Keyword không được để trống', false); return; }
            const btn = el('btnKwEditSave');
            btn.disabled = true;
            try {
                await adminApi(kwUrl(kwProvider) + '/' + encodeURIComponent(kwEditId), { keyword: kw, status: el('kwEditStatus').value }, 'PUT');
                closeKwModal();
                toast('Đã cập nhật keyword', true);
                await reloadKeywords();
            } catch (e) {
                setMsg('kwEditMsg', e.message, false);
            } finally { btn.disabled = false; }
        }
        async function toggleKeyword(id) {
            const it = kwItems.find(x => x.id === id);
            if (!it) return;
            const next = it.status === 'active' ? 'disabled' : 'active';
            try {
                await adminApi(kwUrl(kwProvider) + '/' + encodeURIComponent(id), { status: next }, 'PUT');
                toast(next === 'active' ? 'Đã bật lại keyword' : 'Đã tạm tắt keyword', true);
                await reloadKeywords();
            } catch (e) { toast(e.message, false); }
        }
        async function deleteKeyword(id) {
            const it = kwItems.find(x => x.id === id);
            if (!it || !confirm('Xóa keyword "' + it.keyword + '" khỏi ' + kwProvider + '?')) return;
            try {
                await adminApi(kwUrl(kwProvider) + '/' + encodeURIComponent(id), undefined, 'DELETE');
                toast('Đã xóa keyword', true);
                await reloadKeywords();
            } catch (e) { toast(e.message, false); }
        }

        // ---- Thông báo popup ----
        const NT_DEFAULT_TITLE = 'Thông báo từ admin';
        let ntItems = [], ntEditId = null, ntBusy = false;

        function updateNtLen() { el('ntLen').textContent = el('ntContent').value.length + ' / 5000 ký tự'; }
        function ntResetForm() {
            ntEditId = null;
            el('ntTitle').value = NT_DEFAULT_TITLE;
            el('ntContent').value = '';
            el('ntActive').checked = true;
            el('ntFormTitle').textContent = 'Tạo thông báo mới';
            el('btnNtSave').textContent = 'Lưu thông báo';
            el('btnNtCancel').style.display = 'none';
            updateNtLen();
        }
        function ntShort(s, n) {
            s = String(s || '').split(NL).join(' ');
            return s.length > n ? s.slice(0, n) + '…' : s;
        }
        function renderNotices() {
            const active = ntItems.find(x => x.is_active);
            el('ntCurrent').innerHTML = active
                ? '<div class="nt-current"><div><b>' + esc(active.title) + '</b> <span class="badge badge-success">ĐANG BẬT</span>' +
                  '<div class="nt-content" style="margin-top:6px;max-width:none;white-space:pre-wrap">' + esc(active.content) + '</div></div></div>'
                : '<div class="skipped">Hiện chưa có thông báo nào đang bật — người dùng sẽ không thấy popup.</div>';
            el('ntBody').innerHTML = ntItems.length ? ntItems.map(it =>
                '<tr><td><b>' + esc(it.title) + '</b></td><td class="nt-content">' + esc(ntShort(it.content, 140)) + '</td><td>' +
                (it.is_active ? '<span class="badge badge-success">ĐANG BẬT</span>' : '<span class="badge badge-muted">TẮT</span>') +
                '</td><td class="date-cell">' + esc(fmtTime(it.updated_at)) + '</td><td><div class="row-actions">' +
                '<button class="btn-secondary btn-sm" data-nact="toggle" data-id="' + esc(it.id) + '">' + (it.is_active ? 'Tắt' : 'Bật') + '</button>' +
                '<button class="btn-secondary btn-sm" data-nact="edit" data-id="' + esc(it.id) + '">✎ Sửa</button>' +
                '<button class="btn-danger btn-sm" data-nact="del" data-id="' + esc(it.id) + '">Xóa</button></div></td></tr>').join('')
                : '<tr><td colspan="5" class="skipped">Chưa có thông báo nào</td></tr>';
        }
        async function loadNotices() {
            try {
                ntItems = (await adminApi('/api/admin/notifications')).data || [];
                loaded.notices = true;
                renderNotices();
            } catch (e) {
                toast(e.message, false);
                el('ntCurrent').innerHTML = '<div class="error-cell">' + esc(e.message) + '</div>';
                el('ntBody').innerHTML = '<tr><td colspan="5" class="error-cell">' + esc(e.message) + '</td></tr>';
            }
        }
        async function saveNotice() {
            if (ntBusy) return;
            const content = el('ntContent').value.trim();
            if (!content) { setMsg('ntMsg', 'Nội dung thông báo không được để trống', false); el('ntContent').focus(); return; }
            const body = { title: el('ntTitle').value.trim() || NT_DEFAULT_TITLE, content: content, is_active: el('ntActive').checked };
            const editing = ntEditId;
            ntBusy = true; el('btnNtSave').disabled = true;
            try {
                if (editing) await adminApi('/api/admin/notifications/' + encodeURIComponent(editing), body, 'PUT');
                else await adminApi('/api/admin/notifications', body);
                toast(editing ? 'Đã cập nhật thông báo' : 'Đã lưu thông báo', true);
                setMsg('ntMsg', '');
                ntResetForm();
                await loadNotices();
            } catch (e) {
                setMsg('ntMsg', e.message, false);
                toast(e.message, false);
            } finally { ntBusy = false; el('btnNtSave').disabled = false; }
        }
        function editNotice(id) {
            const it = ntItems.find(x => x.id === id);
            if (!it) return;
            ntEditId = id;
            el('ntTitle').value = it.title;
            el('ntContent').value = it.content;
            el('ntActive').checked = it.is_active;
            el('ntFormTitle').textContent = 'Chỉnh sửa thông báo';
            el('btnNtSave').textContent = 'Lưu thay đổi';
            el('btnNtCancel').style.display = '';
            setMsg('ntMsg', '');
            updateNtLen();
            el('ntFormTitle').scrollIntoView({ behavior: 'smooth', block: 'center' });
            el('ntContent').focus();
        }
        async function toggleNotice(id) {
            const it = ntItems.find(x => x.id === id);
            if (!it) return;
            try {
                await adminApi('/api/admin/notifications/' + encodeURIComponent(id) + '/status', { is_active: !it.is_active }, 'PATCH');
                toast(it.is_active ? 'Đã tắt thông báo' : 'Đã bật thông báo (các thông báo khác được tắt)', true);
                await loadNotices();
            } catch (e) { toast(e.message, false); }
        }
        async function deleteNotice(id) {
            const it = ntItems.find(x => x.id === id);
            if (!it || !confirm('Xóa thông báo "' + it.title + '"? Người dùng sẽ không còn nhận thông báo này.')) return;
            try {
                await adminApi('/api/admin/notifications/' + encodeURIComponent(id), undefined, 'DELETE');
                if (ntEditId === id) ntResetForm();
                toast('Đã xóa thông báo', true);
                await loadNotices();
            } catch (e) { toast(e.message, false); }
        }
        function previewNotice() {
            const content = el('ntContent').value.trim();
            if (!content) { toast('Hãy nhập nội dung để xem trước', false); return; }
            if (typeof window.showNoticePopup !== 'function') { toast('Không mở được popup xem trước', false); return; }
            window.showNoticePopup(el('ntTitle').value.trim() || NT_DEFAULT_TITLE, content);
        }

        // ---- khởi tạo ----
        (function () {
            el('kwProviderSel').innerHTML = REGISTRARS.map(r => '<option value="' + esc(r) + '">' + esc(r) + '</option>').join('');
            el('kwProviderSel').value = kwProvider;
            renderKwProviders();
            el('kwProviders').addEventListener('click', e => {
                const b = e.target.closest('button[data-p]');
                if (b) selectKwProvider(b.dataset.p);
            });
            el('kwProviderSel').addEventListener('change', e => selectKwProvider(e.target.value));
            el('kwForm').addEventListener('submit', addKeyword);
            el('btnKwReload').addEventListener('click', reloadKeywords);
            let kwTimer = null;
            el('kwSearch').addEventListener('input', () => { clearTimeout(kwTimer); kwTimer = setTimeout(loadKeywords, 300); });
            el('kwBody').addEventListener('click', e => {
                const b = e.target.closest('button[data-kact]');
                if (!b) return;
                if (b.dataset.kact === 'toggle') toggleKeyword(b.dataset.id);
                else if (b.dataset.kact === 'edit') openKwModal(b.dataset.id);
                else if (b.dataset.kact === 'del') deleteKeyword(b.dataset.id);
            });
            el('kwModalClose').addEventListener('click', closeKwModal);
            kwModal.addEventListener('click', e => { if (e.target === kwModal) closeKwModal(); });
            el('btnKwEditSave').addEventListener('click', saveKwEdit);
            el('kwEditInput').addEventListener('keydown', e => { if (e.key === 'Enter') saveKwEdit(); });
            document.addEventListener('keydown', e => { if (e.key === 'Escape' && kwModal.classList.contains('show')) closeKwModal(); });

            el('ntContent').addEventListener('input', updateNtLen);
            el('btnNtSave').addEventListener('click', saveNotice);
            el('btnNtPreview').addEventListener('click', previewNotice);
            el('btnNtCancel').addEventListener('click', () => { ntResetForm(); setMsg('ntMsg', ''); });
            el('ntBody').addEventListener('click', e => {
                const b = e.target.closest('button[data-nact]');
                if (!b) return;
                if (b.dataset.nact === 'toggle') toggleNotice(b.dataset.id);
                else if (b.dataset.nact === 'edit') editNotice(b.dataset.id);
                else if (b.dataset.nact === 'del') deleteNotice(b.dataset.id);
            });
            updateNtLen();
        })();
    </script>
{% endif %}
</body>
</html>
"""


LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Đăng nhập — Domain Buy Checker</title>
    <meta name="robots" content="noindex,nofollow">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', system-ui, sans-serif;
            background: #0b0f19; color: #e2e8f0; min-height: 100vh;
            display: flex; align-items: center; justify-content: center; padding: 20px;
            background-image:
                radial-gradient(ellipse 80% 50% at 50% -20%, rgba(59,130,246,.15), transparent),
                radial-gradient(ellipse 60% 40% at 100% 100%, rgba(139,92,246,.08), transparent);
        }
        .box {
            width: 100%; max-width: 380px; background: #111827; border: 1px solid #1e293b;
            border-radius: 16px; padding: 32px 28px; box-shadow: 0 20px 50px rgba(0,0,0,.45);
        }
        .logo {
            width: 48px; height: 48px; border-radius: 12px; margin: 0 auto 14px;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            display: flex; align-items: center; justify-content: center; font-size: 24px;
            box-shadow: 0 0 24px rgba(59,130,246,.35);
        }
        h1 { font-size: 1.25rem; text-align: center; margin-bottom: 4px; }
        .sub { text-align: center; font-size: .8rem; color: #64748b; margin-bottom: 22px; }
        label { display: block; font-size: 12.5px; color: #94a3b8; margin: 14px 0 6px; }
        input {
            width: 100%; padding: 11px 13px; background: #0b0f19; border: 1px solid #1e293b;
            border-radius: 8px; color: #e2e8f0; font-size: 14px; font-family: inherit;
        }
        input:focus { outline: none; border-color: #3b82f6; box-shadow: 0 0 0 3px rgba(59,130,246,.2); }
        button {
            width: 100%; margin-top: 22px; padding: 11px; border: none; border-radius: 8px;
            background: linear-gradient(135deg, #3b82f6, #2563eb); color: #fff;
            font-size: 14px; font-weight: 600; cursor: pointer; font-family: inherit;
        }
        button:hover { filter: brightness(1.1); }
        .err {
            margin-top: 16px; padding: 10px 12px; border-radius: 8px; font-size: 13px;
            background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.3); color: #f87171;
        }
    </style>
</head>
<body>
    <form class="box" method="post" action="/login" autocomplete="on">
        <div class="logo">◈</div>
        <h1>Domain Buy Checker</h1>
        <p class="sub">Đăng nhập để tiếp tục</p>
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
        <label for="username">Tên đăng nhập</label>
        <input id="username" name="username" type="text" autocomplete="username" required autofocus>
        <label for="password">Mật khẩu</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        {% if error %}<div class="err">{{ error }}</div>{% endif %}
        <button type="submit">Đăng nhập</button>
    </form>
</body>
</html>
"""


# ==========================================
# 4. ROUTES
# ==========================================
@app.route("/healthz")
def healthz():
    return "ok", 200


@app.route("/login", methods=["GET", "POST"])
def login():
    if not auth_ready():
        return "Chưa kết nối được MongoDB và chưa cấu hình APP_USERS trên server.", 503
    if session.get("user"):
        return redirect(url_for("index"))

    ip = request.remote_addr or "unknown"
    error, status = None, 200

    if request.method == "POST":
        if not _csrf_ok(request.form.get("csrf_token", "")):
            error, status = "Phiên đã hết hạn, vui lòng thử lại.", 400
        elif login_limiter.blocked(ip, LOGIN_MAX_FAILS, LOGIN_WINDOW_SEC):
            error, status = "Thử sai quá nhiều lần. Vui lòng đợi vài phút rồi thử lại.", 429
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            rec = authenticate(username, password)
            if rec:
                login_limiter.clear(ip)
                session.clear()                                   # chống session fixation
                session["user"] = rec["username"]
                session["pv"] = rec["pv"]
                session["csrf"] = secrets.token_urlsafe(32)
                session.permanent = True
                log.info("Đăng nhập thành công: %s (%s)", username, ip)
                return redirect(url_for("index"))
            login_limiter.hit(ip, LOGIN_WINDOW_SEC)
            log.warning("Đăng nhập sai: user=%r ip=%s", username[:40], ip)
            time.sleep(0.4)
            error, status = "Sai tên đăng nhập hoặc mật khẩu.", 401

    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(32)
    return render_template_string(LOGIN_TEMPLATE, error=error, csrf_token=session["csrf"]), status


@app.route("/logout", methods=["POST"])
def logout():
    if _csrf_ok(request.form.get("csrf_token", "")):
        session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(32)
    return render_template_string(
        HTML_TEMPLATE, username=session["user"], csrf_token=session["csrf"],
        is_admin=is_admin(), registrars=RULE_REGISTRARS, rules_summary=rules_summary(),
        check_options=get_check_options(), check_option_defs=CHECK_OPTIONS,
        gd_vat_pct=("%g" % (GD_VAT_RATE * 100)),
        gd_rate=format(int(round(GD_USD_VND)), ",").replace(",", "."),
    )


@app.route("/api/check", methods=["POST"])
@api_guard
def api_check():
    domain = ""
    try:
        data = request.get_json(silent=True) or {}
        domain = str(data.get("domain", "")).strip().lower().rstrip(".")
        if not DOMAIN_RE.match(domain):
            return jsonify(error="Domain không hợp lệ", failed=True), 400

        options = data.get("options") or {}
        allowed = get_check_options()          # admin không cho phép mục nào → mục đó KHÔNG BAO GIỜ chạy
        opt = lambda k: bool(allowed.get(k, True)) and bool(options.get(k, True))  # noqa: E731
        check_buy, check_reg = opt("check_buy"), opt("check_registrar")
        check_hold, check_dates, check_cf = opt("check_hold"), opt("check_dates"), opt("check_cf")

        # ---- WHOIS / RDAP trước: cần biết đã ĐK hay chưa ----
        info = None
        if check_buy or check_reg or check_hold or check_dates:
            info = get_domain_info(domain)

        # ---- Cloudflare: CHỈ gọi khi mục "Cloudflare Banned" được chọn (và admin cho phép) ----
        cf = None
        if check_cf:
            try:
                cf = check_cf_eligibility(domain)
            except Exception:  # noqa: BLE001  (lỗi CF không được làm hỏng các cột khác)
                log.exception("Lỗi kiểm tra Cloudflare %r", domain)
                cf = _cf_result(_badge("badge-danger", "Lỗi Call API CF"), failed=True)
            # WHOIS không chắc chắn nhưng CF báo "chưa ĐK" (1049) → dùng làm bằng chứng bổ sung
            if info and info["state"] == "unknown" and cf["unregistered"]:
                info = _unregistered_info()

        # ---- Verdict mua ----
        can_buy, buy_html = False, "Bỏ qua"
        if check_buy:
            results, tld_ok = check_buyability(domain)
            state = info["state"] if info else "unknown"
            cf_bad = bool(cf) and (cf["failed"] or cf["blocked"])      # không chọn CF → bỏ qua hoàn toàn
            can_buy = state == "unregistered" and tld_ok and not cf_bad
            buy_html = format_buyability_html(results, tld_ok, state, cf)

        # ---- Cờ lỗi để frontend đưa vào danh sách Retry ----
        failed = False
        if info and info["state"] == "unknown":
            failed = True
        if cf and cf["failed"]:
            failed = True

        return jsonify({
            "domain": domain,
            "buy_html": buy_html,
            "can_buy": can_buy,
            "cf_add_status": (cf["html"] if cf else "") if check_cf else "Bỏ qua",
            "options": {k: opt(k) for k in CHECK_OPTION_KEYS},
            "registrar": (info["registrar"] if info else "Bỏ qua") if check_reg else "Bỏ qua",
            "status": (info["status_html"] if info else "Bỏ qua") if check_hold else "Bỏ qua",
            "created": info["created"] if (info and check_dates) else None,
            "expires": info["expires"] if (info and check_dates) else None,
            "failed": failed,
        })
    except Exception:  # noqa: BLE001
        log.exception("Lỗi khi xử lý domain %r", domain)
        return jsonify({
            "domain": domain or "Unknown",
            "buy_html": _badge("badge-danger", "Lỗi"),
            "can_buy": False,
            "cf_add_status": "Lỗi Backend",
            "registrar": "Lỗi",
            "status": "Lỗi",
            "created": None,
            "expires": None,
            "failed": True,
        }), 500


@app.route("/api/check-options", methods=["GET"])
@user_read_guard
def api_check_options():
    """Các mục kiểm tra mà admin cho phép (user nào cũng đọc được)."""
    return jsonify(options=get_check_options())


@app.route("/api/transfer-check", methods=["POST"])
@api_guard
def api_transfer_check():
    domain = ""
    try:
        data = request.get_json(silent=True) or {}
        domain = str(data.get("domain", "")).strip().lower().rstrip(".")
        if not DOMAIN_RE.match(domain):
            return jsonify(error="Domain không hợp lệ", failed=True), 400
        return jsonify(check_transfer_eligibility(domain))
    except Exception:  # noqa: BLE001
        log.exception("Lỗi kiểm tra transfer %r", domain)
        return jsonify({
            "domain": domain or "Unknown", "eligible": False, "failed": True, "age_days": None,
            "reasons": [], "registrar": "Lỗi", "status": "Lỗi", "created": None, "expires": None,
            "result_html": _badge("badge-danger", "Lỗi"),
        }), 500


@app.route("/api/price-check", methods=["POST"])
@api_guard
def api_price_check():
    domain = ""
    try:
        data = request.get_json(silent=True) or {}
        domain = str(data.get("domain", "")).strip().lower().rstrip(".")
        if not DOMAIN_RE.match(domain):
            return jsonify(error="Domain không hợp lệ", failed=True), 400
        token, mode = resolve_gd_token(session.get("user"))
        res = check_godaddy_price(domain, token, mode)
        res["domain"] = domain
        res["token_mode"] = mode
        res["need_token"] = res.get("state") in ("ratelimit", "auth", "nokey")   # → giao diện mở popup nhập token
        return jsonify(res)
    except Exception:  # noqa: BLE001
        log.exception("Lỗi kiểm tra giá %r", domain)
        return jsonify({
            "domain": domain or "Unknown", "state": "error", "failed": True,
            "result_html": _badge("badge-danger", "Lỗi"), "price_usd": "", "price_vat": "", "price_vnd": "",
        }), 500


# ---------------- Token API GoDaddy: người dùng chọn hệ thống / cá nhân ----------------
@app.route("/api/gd-token", methods=["GET"])
@user_read_guard
def api_gd_token_get():
    user = session["user"]
    if user == ADMIN_USERNAME:
        return jsonify(is_admin=True, mode="system", has_personal=False, masked="")
    mode, token = get_gd_user_pref(user, force=True)
    return jsonify(mode=mode, has_personal=bool(token), masked=_gd_mask(token))


@app.route("/api/gd-token", methods=["POST"])
@api_guard
def api_gd_token_save():
    """Lưu lựa chọn của tài khoản: {"mode": "system"} hoặc {"mode": "personal", "token": "..."}.
    Token cá nhân được lưu vĩnh viễn theo tài khoản; chuyển về "system" KHÔNG xóa token đã lưu
    (lần sau chọn lại "personal" mà không nhập token thì dùng lại token đã lưu)."""
    user = session["user"]
    if user == ADMIN_USERNAME:
        return jsonify(error="Admin dùng token hệ thống — chỉnh ở tab \"API GoDaddy\""), 400
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    mode = data.get("mode")
    if mode not in ("system", "personal"):
        return jsonify(error="Lựa chọn không hợp lệ"), 400
    warning = ""
    upd = {"gd_mode": mode, "gd_updated_at": _now()}
    if mode == "personal":
        raw = data.get("token")
        if isinstance(raw, str) and raw.strip():
            token, err = _gd_clean_token(raw)
            if err:
                return jsonify(error=err), 400
            verdict, msg = gd_test_token(token)
            if verdict == "invalid":
                return jsonify(error=msg), 400
            if verdict == "unknown":
                warning = msg
            upd["gd_token"] = token
        else:
            token = get_gd_user_pref(user, force=True)[1]
            if not token:
                return jsonify(error="Chưa nhập token cá nhân"), 400
    try:
        # upsert theo tên tài khoản: tài khoản khai báo trong biến môi trường (không có trong collection users) cũng lưu được
        if mode == "system" and "gd_token" not in upd:
            old = db.app_settings.find_one({"_id": _gd_user_id(user)}) is None
            if old:      # chưa có bản ghi mới: chuyển token cũ (nếu có) sang để không mất khi đổi lựa chọn
                legacy = db.users.find_one({"username_lower": user.lower()}, {"gd_token": 1}) or {}
                if legacy.get("gd_token"):
                    upd["gd_token"] = legacy["gd_token"]
        elif mode == "personal" and "gd_token" not in upd:
            upd["gd_token"] = token       # dùng lại token đã lưu (đọc ở trên, có thể từ bản ghi cũ)
        upd["username"] = user
        db.app_settings.update_one({"_id": _gd_user_id(user)}, {"$set": upd}, upsert=True)
    except PyMongoError:
        log.exception("Lỗi lưu token GoDaddy cá nhân của %s", user)
        return jsonify(error="Lỗi cơ sở dữ liệu — chưa lưu được"), 503
    _invalidate_gd_token_cache()
    new_mode, new_token = get_gd_user_pref(user, force=True)
    log.info("User %s chọn token GoDaddy: %s", user, new_mode)
    return jsonify(ok=True, mode=new_mode, has_personal=bool(new_token), masked=_gd_mask(new_token), warning=warning)


# ---------------- ADMIN: token API GoDaddy hệ thống ----------------
@app.route("/api/admin/gd-token", methods=["GET"])
@admin_guard
def api_admin_gd_token():
    token, source = get_gd_system_token(force=True)
    doc, personal = {}, 0
    db = get_db()
    if db is not None:
        try:
            doc = db.app_settings.find_one({"_id": _GD_SYS_ID}) or {}
            personal = db.app_settings.count_documents(
                {"_id": {"$regex": "^" + _GD_USER_PREFIX}, "gd_mode": "personal", "gd_token": {"$exists": True, "$ne": ""}})
        except PyMongoError:
            log.exception("Lỗi đọc cài đặt token GoDaddy")
    return jsonify(token=token, source=source, env_set=bool(GODADDY_PAT),
                   updated_at=_iso(doc.get("updated_at")), updated_by=doc.get("updated_by"),
                   personal_users=personal)


@app.route("/api/admin/gd-token", methods=["POST"])
@admin_guard
def api_admin_gd_token_save():
    """Đặt token hệ thống mới; để trống = xóa giá trị đã lưu và quay về biến môi trường GODADDY_PAT."""
    db = get_db()
    if db is None:
        return _no_db()
    raw = (request.get_json(silent=True) or {}).get("token")
    if not isinstance(raw, str):
        return jsonify(error="Dữ liệu không hợp lệ"), 400
    note = ""
    try:
        if not raw.strip():
            db.app_settings.delete_one({"_id": _GD_SYS_ID})
            log.info("Admin %s xóa token GoDaddy hệ thống (quay về biến môi trường)", session["user"])
        else:
            token, err = _gd_clean_token(raw)
            if err:
                return jsonify(error=err), 400
            verdict, note = gd_test_token(token)
            if verdict == "invalid":
                return jsonify(error=note), 400
            db.app_settings.update_one(
                {"_id": _GD_SYS_ID},
                {"$set": {"token": token, "updated_at": _now(), "updated_by": session["user"]}}, upsert=True)
            log.info("Admin %s cập nhật token GoDaddy hệ thống", session["user"])
    except PyMongoError:
        log.exception("Lỗi lưu token GoDaddy hệ thống")
        return jsonify(error="Lỗi cơ sở dữ liệu — chưa lưu được"), 503
    _invalidate_gd_token_cache()
    token, source = get_gd_system_token(force=True)
    return jsonify(ok=True, token=token, source=source, env_set=bool(GODADDY_PAT), note=note)


# ---------------- ADMIN: giá cố định GoDaddy theo đuôi ----------------
@app.route("/api/admin/gd-prices", methods=["GET"])
@admin_guard
def api_admin_gd_prices():
    items = get_gd_fixed_prices(force=True)
    return jsonify(text=fixed_prices_to_text(items), count=len(items))


@app.route("/api/admin/gd-prices", methods=["POST"])
@admin_guard
def api_admin_gd_prices_save():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    text = data.get("text")
    if not isinstance(text, str) or len(text) > 100000:
        return jsonify(error="Dữ liệu không hợp lệ"), 400
    items, errors = parse_fixed_price_text(text)
    if errors:
        return jsonify(error=" · ".join(errors[:5]) + (f" · (+{len(errors) - 5} lỗi nữa)" if len(errors) > 5 else "")), 400
    try:
        db.app_settings.update_one(
            {"_id": _GD_FIXED_ID},
            {"$set": {"items": [{"suffix": k, "price": v} for k, v in sorted(items.items())],
                      "updated_at": _now(), "updated_by": session["user"]}},
            upsert=True)
    except PyMongoError:
        log.exception("Lỗi lưu giá cố định GoDaddy")
        return jsonify(error="Lỗi cơ sở dữ liệu — chưa lưu được"), 503
    _invalidate_gd_fixed()
    log.info("Admin %s cập nhật giá cố định GoDaddy (%d đuôi)", session["user"], len(items))
    return jsonify(ok=True, text=fixed_prices_to_text(items), count=len(items))


# ---------------- ADMIN: tài khoản ----------------
def _no_db():
    return jsonify(error="Chưa kết nối được MongoDB — kiểm tra MONGODB_URI / Network Access trên Atlas"), 503


@app.route("/api/admin/users", methods=["GET"])
@admin_guard
def api_admin_users():
    db = get_db()
    if db is None:
        return _no_db()
    items, names = [], set()
    for doc in db.users.find({}).sort("created_at", 1):
        names.add(doc["username"].lower())
        items.append({
            "username": doc["username"],
            "role": "admin" if doc["username"] == ADMIN_USERNAME else "user",
            "created_at": _iso(doc.get("created_at")), "updated_at": _iso(doc.get("updated_at")),
            "default_pw": bool(doc.get("default_pw")), "source": "db",
        })
    for name in USERS:                      # tài khoản cũ từ APP_USERS (chỉ đọc)
        if name.lower() not in names:
            items.append({"username": name, "role": "admin" if name == ADMIN_USERNAME else "user",
                          "created_at": None, "updated_at": None, "default_pw": False, "source": "env"})
    return jsonify(users=items)


@app.route("/api/admin/users/create", methods=["POST"])
@admin_guard
def api_admin_user_create():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    err = _validate_username(username) or _validate_password(password)
    if err:
        return jsonify(error=err), 400
    now = _now()
    try:
        db.users.insert_one({
            "username": username, "username_lower": username.lower(),
            "password_hash": generate_password_hash(password), "pv": secrets.token_hex(4),
            "default_pw": False, "created_at": now, "updated_at": now, "created_by": session["user"],
        })
    except DuplicateKeyError:
        return jsonify(error="Tên đăng nhập đã tồn tại"), 409
    log.info("Admin %s tạo tài khoản %s", session["user"], username)
    return jsonify(ok=True)


@app.route("/api/admin/users/update", methods=["POST"])
@admin_guard
def api_admin_user_update():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    target = str(data.get("username", "")).strip()
    new_name = str(data.get("new_username", "")).strip()
    password = str(data.get("password", ""))
    doc = db.users.find_one({"username": target})
    if not doc:
        return jsonify(error="Không tìm thấy tài khoản"), 404
    upd = {}
    if new_name and new_name != doc["username"]:
        if doc["username"] == ADMIN_USERNAME:
            return jsonify(error='Không thể đổi tên tài khoản "admin"'), 400
        err = _validate_username(new_name)
        if err:
            return jsonify(error=err), 400
        upd.update(username=new_name, username_lower=new_name.lower())
    new_pv = None
    if password:
        err = _validate_password(password)
        if err:
            return jsonify(error=err), 400
        new_pv = secrets.token_hex(4)
        upd.update(password_hash=generate_password_hash(password), pv=new_pv, default_pw=False)
    if not upd:
        return jsonify(error="Không có thay đổi nào"), 400
    upd["updated_at"] = _now()
    try:
        db.users.update_one({"_id": doc["_id"]}, {"$set": upd})
    except DuplicateKeyError:
        return jsonify(error="Tên đăng nhập đã tồn tại"), 409
    _clear_user_cache()
    if new_pv and doc["username"] == session.get("user"):
        session["pv"] = new_pv                       # admin tự đổi pass → giữ phiên của chính mình
    log.info("Admin %s sửa tài khoản %s", session["user"], target)
    return jsonify(ok=True)


@app.route("/api/admin/users/delete", methods=["POST"])
@admin_guard
def api_admin_user_delete():
    db = get_db()
    if db is None:
        return _no_db()
    target = str((request.get_json(silent=True) or {}).get("username", "")).strip()
    if target.lower() == ADMIN_USERNAME:
        return jsonify(error='Không thể xóa tài khoản "admin"'), 400
    res = db.users.delete_one({"username": target})
    if not res.deleted_count:
        return jsonify(error="Không tìm thấy tài khoản"), 404
    _clear_user_cache()
    try:
        db.app_settings.delete_one({"_id": _gd_user_id(target)})      # xóa luôn token GoDaddy cá nhân của tài khoản
        _invalidate_gd_token_cache()
    except PyMongoError:
        log.exception("Không xóa được token GoDaddy cá nhân của %s", target)
    log.info("Admin %s xóa tài khoản %s", session["user"], target)
    return jsonify(ok=True)


# ---------------- ADMIN: đuôi cấm / cho phép ----------------
@app.route("/api/admin/check-options", methods=["GET"])
@admin_guard
def api_admin_check_options():
    return jsonify(options=get_check_options(force=True))


@app.route("/api/admin/check-options", methods=["POST"])
@admin_guard
def api_admin_check_options_save():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    raw = data.get("options")
    if not isinstance(raw, dict):
        return jsonify(error="Dữ liệu không hợp lệ"), 400
    opts = {k: bool(raw.get(k, False)) for k in CHECK_OPTION_KEYS}
    if not any(opts.values()):
        return jsonify(error="Phải bật ít nhất 1 mục kiểm tra"), 400
    try:
        db.app_settings.update_one(
            {"_id": "check_options"},
            {"$set": {"options": opts, "updated_at": _now(), "updated_by": session["user"]}},
            upsert=True)
    except PyMongoError:
        log.exception("Lỗi lưu cài đặt kiểm tra")
        return jsonify(error="Lỗi cơ sở dữ liệu — chưa lưu được"), 503
    _invalidate_check_options()
    log.info("Admin %s cập nhật cài đặt kiểm tra: %s", session["user"], opts)
    return jsonify(ok=True, options=get_check_options(force=True))


@app.route("/api/admin/rules", methods=["GET"])
@admin_guard
def api_admin_rules():
    rules, _ = get_config(force=True)
    return jsonify(rules={r: _rule_to_lists(rules[r]) for r in RULE_REGISTRARS})


@app.route("/api/admin/rules/save", methods=["POST"])
@admin_guard
def api_admin_rules_save():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    reg = data.get("registrar")
    if reg not in RULE_REGISTRARS:
        return jsonify(error="Nhà cung cấp không hợp lệ"), 400
    banned, b1 = _clean_list(data.get("banned"), normalize_suffix)
    allowed, b2 = _clean_list(data.get("allowed"), normalize_suffix)
    keywords, b3 = _clean_list(data.get("keywords"), normalize_keyword)
    bad = b1 + b2 + b3
    if bad:
        return jsonify(error="Giá trị không hợp lệ: " + ", ".join(bad[:10])), 400
    db.tld_rules.update_one(
        {"registrar": reg},
        {"$set": {"banned": banned, "allowed": allowed, "keywords": keywords,
                  "updated_at": _now(), "updated_by": session["user"]}},
        upsert=True,
    )
    _invalidate_config()
    rules, _ = get_config(force=True)
    log.info("Admin %s cập nhật quy tắc đuôi của %s", session["user"], reg)
    return jsonify(ok=True, rule=_rule_to_lists(rules[reg]), summary=rules_summary())


@app.route("/api/admin/rules/reset", methods=["POST"])
@admin_guard
def api_admin_rules_reset():
    db = get_db()
    if db is None:
        return _no_db()
    reg = (request.get_json(silent=True) or {}).get("registrar")
    if reg not in RULE_REGISTRARS:
        return jsonify(error="Nhà cung cấp không hợp lệ"), 400
    db.tld_rules.update_one(
        {"registrar": reg},
        {"$set": {**copy.deepcopy(DEFAULT_RULES[reg]), "updated_at": _now(), "updated_by": session["user"]}},
        upsert=True,
    )
    _invalidate_config()
    rules, _ = get_config(force=True)
    log.info("Admin %s khôi phục mặc định quy tắc đuôi của %s", session["user"], reg)
    return jsonify(ok=True, rule=_rule_to_lists(rules[reg]), summary=rules_summary())


# ---------------- ADMIN: domain cấm (danh sách ẩn) ----------------
@app.route("/api/admin/blocks", methods=["GET"])
@admin_guard
def api_admin_blocks():
    db = get_db()
    if db is None:
        return _no_db()
    q = request.args.get("q", "").strip().lower()[:100]
    flt = {"domain": {"$regex": re.escape(q)}} if q else {}
    total = db.domain_blocks.count_documents(flt)
    items = [{
        "domain": d["domain"], "registrars": sorted(d.get("registrars") or []),
        "added_by": d.get("added_by"), "created_at": _iso(d.get("created_at")),
    } for d in db.domain_blocks.find(flt).sort("created_at", -1).limit(500)]
    return jsonify(total=total, items=items)


@app.route("/api/admin/blocks/add", methods=["POST"])
@admin_guard
def api_admin_blocks_add():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    regs = [r for r in RULE_REGISTRARS if r in (data.get("registrars") or [])]
    if not regs:
        return jsonify(error="Hãy chọn ít nhất 1 nhà cung cấp"), 400
    domains = extract_domains(data.get("domains", ""))
    if not domains:
        return jsonify(error="Không có domain hợp lệ trong danh sách"), 400
    if len(domains) > 2000:
        return jsonify(error="Tối đa 2000 domain mỗi lần thêm"), 400
    now = _now()
    db.domain_blocks.bulk_write([
        UpdateOne({"domain": d},
                  {"$addToSet": {"registrars": {"$each": regs}},
                   "$set": {"updated_at": now},
                   "$setOnInsert": {"created_at": now, "added_by": session["user"]}},
                  upsert=True)
        for d in domains
    ], ordered=False)
    _invalidate_config()
    log.info("Admin %s thêm %d domain vào danh sách cấm (%s)", session["user"], len(domains), ",".join(regs))
    return jsonify(ok=True, count=len(domains))


@app.route("/api/admin/blocks/remove", methods=["POST"])
@admin_guard
def api_admin_blocks_remove():
    db = get_db()
    if db is None:
        return _no_db()
    data = request.get_json(silent=True) or {}
    domain = str(data.get("domain", "")).strip().lower()
    reg = data.get("registrar")
    if not domain:
        return jsonify(error="Thiếu domain"), 400
    if reg:
        if reg not in RULE_REGISTRARS:
            return jsonify(error="Nhà cung cấp không hợp lệ"), 400
        db.domain_blocks.update_one({"domain": domain}, {"$pull": {"registrars": reg}})
        db.domain_blocks.delete_one({"domain": domain, "registrars": {"$size": 0}})
    else:
        db.domain_blocks.delete_one({"domain": domain})
    _invalidate_config()
    return jsonify(ok=True)


# ---------------- helper chung cho 2 tính năng admin mới ----------------
_PROVIDER_BY_LOWER = {r.lower(): r for r in RULE_REGISTRARS}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _fail(msg, status):
    return jsonify(success=False, error=msg), status


def _json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _oid(value):
    """Chuỗi 24 ký tự hex → ObjectId, ngược lại None (ID không hợp lệ)."""
    if ObjectId is None or not isinstance(value, str) or len(value) != 24 or not ObjectId.is_valid(value):
        return None
    return ObjectId(value)


def _resolve_provider(name):
    return _PROVIDER_BY_LOWER.get(str(name or "").strip().lower())


def db_errors(view):
    """Lỗi MongoDB trong 1 request → JSON 500 thân thiện thay vì làm sập trang."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except PyMongoError:
            log.exception("Lỗi MongoDB ở %s", request.path)
            return _fail("Lỗi cơ sở dữ liệu, vui lòng thử lại", 500)
    return wrapper


# ---------------- ADMIN: keyword cấm theo nhà cung cấp ----------------
def _kw_item(doc):
    return {
        "id": str(doc["_id"]), "provider": doc.get("provider"), "keyword": doc.get("keyword", ""),
        "status": doc.get("status", KW_ACTIVE), "created_by": doc.get("created_by"),
        "created_at": _iso(doc.get("created_at")), "updated_at": _iso(doc.get("updated_at")),
    }


def _kw_status(value, default=KW_ACTIVE):
    if value is None:
        return default
    return value if value in (KW_ACTIVE, KW_DISABLED) else None


@app.route("/api/admin/providers", methods=["GET"])
@admin_guard
@db_errors
def api_admin_providers():
    db = get_db()
    if db is None:
        return _no_db()
    counts = {}
    for row in db.provider_banned_keywords.aggregate(
            [{"$group": {"_id": {"p": "$provider", "s": "$status"}, "n": {"$sum": 1}}}]):
        c = counts.setdefault(row["_id"].get("p"), {"total": 0, "active": 0})
        c["total"] += row["n"]
        if row["_id"].get("s") == KW_ACTIVE:
            c["active"] += row["n"]
    return jsonify(success=True, data=[
        {"id": r, "name": r, "total": counts.get(r, {}).get("total", 0), "active": counts.get(r, {}).get("active", 0)}
        for r in RULE_REGISTRARS])


@app.route("/api/admin/providers/<provider>/banned-keywords", methods=["GET"])
@admin_guard
@db_errors
def api_admin_kw_list(provider):
    prov = _resolve_provider(provider)
    if not prov:
        return _fail("Nhà cung cấp không tồn tại", 404)
    db = get_db()
    if db is None:
        return _no_db()
    flt = {"provider": prov}
    q = request.args.get("q", "").strip().lower()[:100]
    if q:
        flt["normalized_keyword"] = {"$regex": re.escape(q)}
    status = request.args.get("status", "").strip()
    if status:
        if status not in (KW_ACTIVE, KW_DISABLED):
            return _fail("Trạng thái không hợp lệ", 400)
        flt["status"] = status
    total = db.provider_banned_keywords.count_documents(flt)
    items = [_kw_item(d) for d in db.provider_banned_keywords.find(flt).sort("created_at", -1).limit(1000)]
    return jsonify(success=True, data={"provider": prov, "total": total, "items": items})


@app.route("/api/admin/providers/<provider>/banned-keywords", methods=["POST"])
@admin_guard
@db_errors
def api_admin_kw_create(provider):
    prov = _resolve_provider(provider)
    if not prov:
        return _fail("Nhà cung cấp không tồn tại", 404)
    data = _json_body()
    if data is None:
        return _fail("Dữ liệu gửi lên không hợp lệ", 400)
    kw, norm, err = clean_banned_keyword(data.get("keyword"))
    if err:
        return _fail(err, 400)
    status = _kw_status(data.get("status"))
    if status is None:
        return _fail("Trạng thái không hợp lệ", 400)
    db = get_db()
    if db is None:
        return _no_db()
    col = db.provider_banned_keywords
    if col.find_one({"provider": prov, "normalized_keyword": norm}, {"_id": 1}):
        return _fail(f'Keyword "{kw}" đã tồn tại ở {prov}', 409)
    if col.count_documents({"provider": prov}) >= KW_MAX_PER_PROVIDER:
        return _fail(f"Mỗi nhà cung cấp tối đa {KW_MAX_PER_PROVIDER} keyword", 400)
    now = _now()
    doc = {"provider": prov, "keyword": kw, "normalized_keyword": norm, "status": status,
           "created_at": now, "updated_at": now, "created_by": session["user"]}
    try:
        doc["_id"] = col.insert_one(doc).inserted_id
    except DuplicateKeyError:
        return _fail(f'Keyword "{kw}" đã tồn tại ở {prov}', 409)
    _invalidate_config()
    log.info("Admin %s thêm keyword cấm %r cho %s", session["user"], norm, prov)
    return jsonify(success=True, data=_kw_item(doc)), 201


@app.route("/api/admin/providers/<provider>/banned-keywords/<kid>", methods=["PUT"])
@admin_guard
@db_errors
def api_admin_kw_update(provider, kid):
    prov = _resolve_provider(provider)
    if not prov:
        return _fail("Nhà cung cấp không tồn tại", 404)
    oid = _oid(kid)
    if oid is None:
        return _fail("ID không hợp lệ", 400)
    data = _json_body()
    if data is None:
        return _fail("Dữ liệu gửi lên không hợp lệ", 400)
    upd = {}
    if "keyword" in data:
        kw, norm, err = clean_banned_keyword(data.get("keyword"))
        if err:
            return _fail(err, 400)
        upd.update(keyword=kw, normalized_keyword=norm)
    if "status" in data:
        status = _kw_status(data.get("status"), default=None)
        if status is None:
            return _fail("Trạng thái không hợp lệ", 400)
        upd["status"] = status
    if not upd:
        return _fail("Không có thay đổi nào", 400)
    db = get_db()
    if db is None:
        return _no_db()
    col = db.provider_banned_keywords
    cur = col.find_one({"_id": oid, "provider": prov})
    if not cur:
        return _fail("Không tìm thấy keyword", 404)
    if "normalized_keyword" in upd and col.find_one(
            {"provider": prov, "normalized_keyword": upd["normalized_keyword"], "_id": {"$ne": oid}}, {"_id": 1}):
        return _fail(f'Keyword "{upd["keyword"]}" đã tồn tại ở {prov}', 409)
    upd.update(updated_at=_now(), updated_by=session["user"])
    try:
        col.update_one({"_id": oid, "provider": prov}, {"$set": upd})
    except DuplicateKeyError:
        return _fail("Keyword đã tồn tại ở nhà cung cấp này", 409)
    _invalidate_config()
    log.info("Admin %s sửa keyword cấm %s của %s", session["user"], kid, prov)
    return jsonify(success=True, data=_kw_item({**cur, **upd}))


@app.route("/api/admin/providers/<provider>/banned-keywords/<kid>", methods=["DELETE"])
@admin_guard
@db_errors
def api_admin_kw_delete(provider, kid):
    prov = _resolve_provider(provider)
    if not prov:
        return _fail("Nhà cung cấp không tồn tại", 404)
    oid = _oid(kid)
    if oid is None:
        return _fail("ID không hợp lệ", 400)
    db = get_db()
    if db is None:
        return _no_db()
    if not db.provider_banned_keywords.delete_one({"_id": oid, "provider": prov}).deleted_count:
        return _fail("Không tìm thấy keyword", 404)
    _invalidate_config()
    log.info("Admin %s xóa keyword cấm %s của %s", session["user"], kid, prov)
    return jsonify(success=True, data=None)


# ---------------- ADMIN: thông báo popup ----------------
def _notice_item(doc):
    return {
        "id": str(doc["_id"]), "title": doc.get("title") or NOTICE_DEFAULT_TITLE, "content": doc.get("content", ""),
        "is_active": bool(doc.get("is_active")), "created_by": doc.get("created_by"),
        "created_at": _iso(doc.get("created_at")), "updated_at": _iso(doc.get("updated_at")),
    }


def _clean_notice_text(value, limit):
    value = _CTRL_RE.sub("", value.replace("\r\n", "\n").replace("\r", "\n"))
    return value.strip() if len(value.strip()) <= limit else None


def _clean_notice_fields(data, need_content=True):
    """→ ({title?, content?}, lỗi). Title để trống = tiêu đề mặc định; content bắt buộc khi tạo."""
    out = {}
    if "title" in data or need_content:
        raw = data.get("title")
        if raw is not None and not isinstance(raw, str):
            return None, "Tiêu đề không hợp lệ"
        title = _clean_notice_text(raw or "", NOTICE_TITLE_MAX)
        if title is None:
            return None, f"Tiêu đề tối đa {NOTICE_TITLE_MAX} ký tự"
        out["title"] = title.replace("\n", " ") or NOTICE_DEFAULT_TITLE
    if "content" in data or need_content:
        raw = data.get("content")
        if not isinstance(raw, str):
            return None, "Nội dung không hợp lệ"
        content = _clean_notice_text(raw, NOTICE_CONTENT_MAX)
        if content is None:
            return None, f"Nội dung tối đa {NOTICE_CONTENT_MAX} ký tự"
        if not content:
            return None, "Nội dung thông báo không được để trống"
        out["content"] = content
    return out, None


def _set_notice_active(db, oid, active, user):
    """Bật/tắt 1 thông báo. Khi bật: tắt mọi thông báo khác (chỉ 1 thông báo active; index unique
    từng phần chặn race giữa 2 request đồng thời → thử lại vài lần)."""
    col = db.admin_notifications
    now = _now()
    if not active:
        col.update_one({"_id": oid}, {"$set": {"is_active": False, "updated_at": now, "updated_by": user}})
        return True
    for _ in range(3):
        col.update_many({"_id": {"$ne": oid}, "is_active": True}, {"$set": {"is_active": False, "updated_at": now}})
        try:
            col.update_one({"_id": oid}, {"$set": {"is_active": True, "updated_at": now, "updated_by": user}})
            return True
        except DuplicateKeyError:
            continue
    return False


@app.route("/api/admin/notifications", methods=["GET"])
@admin_guard
@db_errors
def api_admin_notices():
    db = get_db()
    if db is None:
        return _no_db()
    items = [_notice_item(d) for d in db.admin_notifications.find({}).sort("created_at", -1).limit(200)]
    return jsonify(success=True, data=items)


@app.route("/api/admin/notifications", methods=["POST"])
@admin_guard
@db_errors
def api_admin_notice_create():
    data = _json_body()
    if data is None:
        return _fail("Dữ liệu gửi lên không hợp lệ", 400)
    fields, err = _clean_notice_fields(data)
    if err:
        return _fail(err, 400)
    active = data.get("is_active", False)
    if not isinstance(active, bool):
        return _fail("Trạng thái không hợp lệ", 400)
    db = get_db()
    if db is None:
        return _no_db()
    now = _now()
    doc = {**fields, "is_active": False, "created_by": session["user"], "created_at": now, "updated_at": now}
    doc["_id"] = db.admin_notifications.insert_one(doc).inserted_id
    if active:
        if not _set_notice_active(db, doc["_id"], True, session["user"]):
            return _fail("Không bật được thông báo (đang có thao tác khác) — hãy thử lại", 409)
        doc["is_active"] = True
    log.info("Admin %s tạo thông báo %s (active=%s)", session["user"], doc["_id"], active)
    return jsonify(success=True, data=_notice_item(doc)), 201


@app.route("/api/admin/notifications/<nid>", methods=["PUT"])
@admin_guard
@db_errors
def api_admin_notice_update(nid):
    oid = _oid(nid)
    if oid is None:
        return _fail("ID không hợp lệ", 400)
    data = _json_body()
    if data is None:
        return _fail("Dữ liệu gửi lên không hợp lệ", 400)
    fields, err = _clean_notice_fields(data, need_content=False)
    if err:
        return _fail(err, 400)
    active = data.get("is_active")
    if active is not None and not isinstance(active, bool):
        return _fail("Trạng thái không hợp lệ", 400)
    if not fields and active is None:
        return _fail("Không có thay đổi nào", 400)
    db = get_db()
    if db is None:
        return _no_db()
    col = db.admin_notifications
    if not col.find_one({"_id": oid}, {"_id": 1}):
        return _fail("Không tìm thấy thông báo", 404)
    if fields:
        col.update_one({"_id": oid}, {"$set": {**fields, "updated_at": _now(), "updated_by": session["user"]}})
    if active is not None and not _set_notice_active(db, oid, active, session["user"]):
        return _fail("Không bật được thông báo (đang có thao tác khác) — hãy thử lại", 409)
    doc = col.find_one({"_id": oid})
    if not doc:
        return _fail("Không tìm thấy thông báo", 404)
    log.info("Admin %s sửa thông báo %s", session["user"], nid)
    return jsonify(success=True, data=_notice_item(doc))


@app.route("/api/admin/notifications/<nid>/status", methods=["PATCH"])
@admin_guard
@db_errors
def api_admin_notice_status(nid):
    oid = _oid(nid)
    if oid is None:
        return _fail("ID không hợp lệ", 400)
    data = _json_body()
    if data is None or not isinstance(data.get("is_active"), bool):
        return _fail("Thiếu hoặc sai giá trị is_active (true/false)", 400)
    db = get_db()
    if db is None:
        return _no_db()
    if not db.admin_notifications.find_one({"_id": oid}, {"_id": 1}):
        return _fail("Không tìm thấy thông báo", 404)
    if not _set_notice_active(db, oid, data["is_active"], session["user"]):
        return _fail("Không bật được thông báo (đang có thao tác khác) — hãy thử lại", 409)
    doc = db.admin_notifications.find_one({"_id": oid})
    if not doc:
        return _fail("Không tìm thấy thông báo", 404)
    log.info("Admin %s %s thông báo %s", session["user"], "bật" if data["is_active"] else "tắt", nid)
    return jsonify(success=True, data=_notice_item(doc))


@app.route("/api/admin/notifications/<nid>", methods=["DELETE"])
@admin_guard
@db_errors
def api_admin_notice_delete(nid):
    oid = _oid(nid)
    if oid is None:
        return _fail("ID không hợp lệ", 400)
    db = get_db()
    if db is None:
        return _no_db()
    if not db.admin_notifications.delete_one({"_id": oid}).deleted_count:
        return _fail("Không tìm thấy thông báo", 404)
    log.info("Admin %s xóa thông báo %s", session["user"], nid)
    return jsonify(success=True, data=None)


# ---------------- USER: thông báo đang bật (popup) ----------------
@app.route("/api/notifications/active", methods=["GET"])
@user_read_guard
def api_notice_active():
    """Chỉ trả title + content của thông báo đang bật (hoặc data=null). Không lộ trường quản trị."""
    db = get_db()
    if db is None:
        return jsonify(success=False, data=None, error="Chưa kết nối được cơ sở dữ liệu"), 503
    try:
        doc = db.admin_notifications.find_one({"is_active": True}, sort=[("updated_at", -1)])
    except PyMongoError:
        log.exception("Lỗi đọc thông báo active")
        return jsonify(success=False, data=None, error="Lỗi cơ sở dữ liệu"), 503
    if not doc or not str(doc.get("content", "")).strip():
        return jsonify(success=True, data=None)
    return jsonify(success=True, data={"title": doc.get("title") or NOTICE_DEFAULT_TITLE, "content": doc["content"]})


try:                       # kết nối MongoDB sớm (lỗi thì tự thử lại ở request sau)
    get_db()
except Exception:  # noqa: BLE001
    log.exception("Khởi tạo MongoDB lỗi")




# ==========================================
# DOMAIN CART CHECKER - WEB EDITION
# ==========================================
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from collections import OrderedDict, Counter
from decimal import InvalidOperation
D = Decimal
ZERO = D("0")
PROVIDER_DISPLAY = {p.upper(): p for p in RULE_REGISTRARS}
# Canonical names and aliases from Smart Note 6.9.26 (providerCanonical).
CART_PROVIDER_ALIASES = {
    "dynadot": "DYNADOT", "dynadot api": "DYNADOT", "dynadot api (new)": "DYNADOT",
    "namecheap": "NAMECHEAP", "sav": "SAV", "spaceship": "SPACESHIP",
    "godaddy": "GODADDY", "go daddy": "GODADDY",
    "regery": "REGERY", "regery.com": "REGERY", "regery api": "REGERY",
    "hosthongkong": "HOSTHONGKONG", "host hong kong": "HOSTHONGKONG",
    "hosthongkong.net": "HOSTHONGKONG", "hosthongkong api": "HOSTHONGKONG", "hhk": "HOSTHONGKONG",
}
PROVIDER_RE = "|".join(re.escape(k).replace(r"\ ", r"\s+") for k in sorted(CART_PROVIDER_ALIASES, key=len, reverse=True))
PROVIDER_HEAD = re.compile(r"^(" + PROVIDER_RE + r")(?=\s|:|$)\s*:?\s*", re.I)
ORDER_RE = re.compile(r"^(DM-[A-Z0-9][A-Z0-9_-]*)\s+[-–—]\s*", re.I)
PRICE_DIFF_USD, PRICE_DIFF_VND = D("10"), D("260000")
PRICE_DIFF_REPORT_USD, PRICE_DIFF_REPORT_VND = D("20"), D("460000")
PRICE_MAX_USD, PRICE_MAX_VND = D("50"), D("1300000")
USD_TO_VND = D(str(_float_env("CART_USD_VND", 26000)))
if not USD_TO_VND.is_finite() or USD_TO_VND <= 0:
    USD_TO_VND = D("26000")
MAX_CART_DOMAINS = 1000
class CartInputError(ValueError):
    pass

@dataclass
class DomainItem:
    domain: str
    price: Decimal
    currency: str = "USD"
@dataclass
class OrderGroup:
    provider: str
    order_id: str
    group_name: str
    domains: List[DomainItem] = field(default_factory=list)
@dataclass
class CartItem:
    domain: str
    price: Decimal
    icann: Decimal = ZERO
@dataclass
class CartData:
    provider: str
    items: List[CartItem] = field(default_factory=list)
    total: Optional[Decimal] = None
    subtotal: Optional[Decimal] = None
    tax_fees: Optional[Decimal] = None
    discount: Decimal = ZERO
    currency: str = "USD"
    extra_fee: Decimal = ZERO
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    final_prices: Dict[str, Decimal] = field(default_factory=dict)
    copy_contract: bool = False

def clean_domain(value):
    value = value.strip().lower().rstrip(".")
    value = re.sub(r"^https?://", "", value).split("/")[0]
    value = re.sub(r"^www\.", "", value)
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    parts = value.split(".")
    if len(parts) < 2 or len(value) > 253 or not re.fullmatch(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})", parts[-1]):
        return ""
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in parts):
        return ""
    return value

def normalize_currency(curr):
    return "VND" if re.search(r"VND|VNĐ|₫|Đ", curr or "", re.I) else "USD"

MONEY_RE = re.compile(r"^\s*(?P<sign>[-−+]?)\s*(?P<pre>USDT|USD|VND|VNĐ|US\$|\$|₫|đ)?\s*(?P<num>\d[\d., ]*)\s*(?P<post>USDT|USD|VND|VNĐ|US\$|\$|₫|đ)?\s*$", re.I)
def parse_price(text, default_currency="USD"):
    text = str(text).strip().replace("\u00a0", " ").replace("\u202f", " ")
    m = MONEY_RE.fullmatch(text)
    if not m:
        raise CartInputError("Không đọc được số tiền: " + text[:80])
    markers = [normalize_currency(i) for i in (m["pre"], m["post"]) if i]
    if len(set(markers)) > 1:
        raise CartInputError("Đơn vị tiền tệ mâu thuẫn")
    curr = markers[0] if markers else default_currency
    n = m["num"].strip()
    if " " in n:
        if not re.fullmatch(r"\d{1,3}(?: \d{3})+(?:[.,]\d{1,2})?", n):
            raise CartInputError("Định dạng tiền không hợp lệ: " + text[:80])
        n = n.replace(" ", "")
    if curr == "VND":
        if re.fullmatch(r"\d{1,3}(?:[.,]\d{3})+", n):
            n = re.sub(r"[.,]", "", n)
        elif re.fullmatch(r"\d+(?:[.,]0{1,2})?", n):
            n = n.replace(",", ".")
        else:
            raise CartInputError("Giá VNĐ không hợp lệ: " + text[:80])
    else:
        if re.fullmatch(r"\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?", n):
            n = n.replace(",", "")
        elif re.fullmatch(r"\d{1,3}(?:\.\d{3})+(?:,\d{1,2})?", n):
            n = n.replace(".", "").replace(",", ".")
        elif re.fullmatch(r"\d+(?:[.,]\d{1,2})?", n):
            n = n.replace(",", ".")
        else:
            raise CartInputError("Định dạng USD không hợp lệ: " + text[:80])
    v = D(n) * (-1 if m["sign"] in ("-", "−") else 1)
    if not v.is_finite() or abs(v) > D("100000000000"):
        raise CartInputError("Số tiền vượt giới hạn")
    return v, curr

def _price_currency(text):
    m = MONEY_RE.fullmatch(text)
    return normalize_currency(m["pre"] or m["post"]) if m and (m["pre"] or m["post"]) else ""

def _clip_line(line):
    # Normalize clipboard-only separators, not domain labels or order IDs.
    line = re.sub(r"[\ufeff\u200b\u2060]", "", line)
    return line.replace("\u00a0", " ").replace("\u202f", " ").strip()

def _domain_line(line):
    s = re.sub(r"^\s*[-*•]\s+", "", _clip_line(line)).replace("**", "").replace(chr(96), "").strip()
    parts = s.split(maxsplit=1)
    if not parts:
        return "", ""
    domain = clean_domain(parts[0])
    rest = parts[1].strip() if len(parts) > 1 else ""
    if domain:
        if rest.startswith(("– ", "— ", "- ")):
            rest = rest[2:].strip()
        return domain, rest
    # Smart Note supports domain.com-19.48 USD, including a hyphen in the domain.
    for m in re.finditer(r"[-–—]", s):
        left, right = s[:m.start()].strip(), s[m.end():].strip()
        if MONEY_RE.fullmatch(right) and (domain := clean_domain(left)):
            return domain, right
    return "", rest

def _prov(value):
    return CART_PROVIDER_ALIASES.get(" ".join(value.lower().split()), "UNKNOWN")

def _provider_heading(line):
    # Only recognize complete headings; do not treat a domain like sav.com as a brand.
    raw = _clip_line(line).strip("*#_ \t")
    raw = raw.strip("[]：: \t-–—")
    return _prov(raw)

def _original_provider_header(line):
    heading = _provider_heading(line)
    if heading != "UNKNOWN":
        return heading, ""
    raw = re.sub(r"^[*#]+\s*", "", _clip_line(line).replace("**", "")).strip()
    m = PROVIDER_HEAD.match(raw)
    if m:
        tail = raw[m.end():].strip()
        # Inline provider labels must be followed by an actual order, never by a price.
        if ORDER_RE.match(tail):
            return _prov(m[1]), tail
    bracketed = re.match(r"^\[([^\]]+)\]\s*(.*)$", raw)
    if bracketed and ORDER_RE.match(bracketed[2]):
        return _prov(bracketed[1]), bracketed[2]
    return "UNKNOWN", line

def parse_original_list(text):
    groups, errors = [], []
    provider, current = "UNKNOWN", None
    by_order = {}
    embedded_domains = []
    lines = [_clip_line(x) for x in text.splitlines()]
    for line_no, s in enumerate(lines, 1):
        if not s:
            continue
        if not groups and s.lower().rstrip(":") in {"đơn", "danh sách gốc", "danh sách gốc (input)"}:
            continue
        if s.strip("*#_ :").casefold() == "chưa rõ ncc":
            provider, current = "UNKNOWN", None
            continue
        new_provider, tail = _original_provider_header(s)
        # Domain-shaped aliases are headings only directly before an order or before any order.
        if new_provider != "UNKNOWN" and not tail and "." in s and current:
            following = next((x for x in lines[line_no:] if x), "")
            if not ORDER_RE.match(following):
                new_provider = "UNKNOWN"
        if new_provider != "UNKNOWN":
            provider, s = new_provider, tail
            if not s:
                current = None
                continue
        s = s.replace("**", "").strip()
        order = ORDER_RE.match(s)
        if order:
            ident = order[1].upper()
            tail = s[order.end():].strip()
            inline = None
            positions = [0] + [m.end() for m in re.finditer(r"\s+", tail)]
            for pos in positions[-12:]:
                dom, raw = _domain_line(tail[pos:])
                if dom and MONEY_RE.fullmatch(raw):
                    inline = (pos, dom, raw)
                    break
            name = tail[:inline[0]].strip(" -–—") if inline else tail
            key = (provider, ident)
            current = by_order.get(key)
            if current is None:
                current = OrderGroup(provider, ident, name)
                groups.append(current)
                by_order[key] = current
            elif current.group_name != name:
                errors.append(f"Dòng {line_no}: mã đơn {ident} bị lặp với tên SEO/nhóm khác")
            if not inline:
                # The earlier Fast Copy bug put "... mua example.com <price>" in the
                # header. Report an unreadable purchase domain unless it appears as
                # a proper item later in the same order. Dots in SEO names alone are fine.
                explicit = re.search(r"\bmua\s+(\S+)", tail, re.I)
                if explicit and (embedded := clean_domain(explicit[1])):
                    embedded_domains.append((line_no, current, embedded))
                continue
            s = tail[inline[0]:]
        elif not current:
            errors.append(f"Dòng {line_no}: chưa có mã đơn DM hợp lệ")
            continue
        domain, raw = _domain_line(s)
        if not domain:
            errors.append(f"Dòng {line_no}: không đọc được domain trong {current.order_id}")
            continue
        try:
            price, curr = parse_price(raw)
            if price < 0:
                raise CartInputError("Giá âm")
            current.domains.append(DomainItem(domain, price, curr))
        except CartInputError:
            errors.append(f"Dòng {line_no}: thiếu/sai giá của {domain} ({current.order_id})")
    for line_no, group, domain in embedded_domains:
        if not any(d.domain == domain for d in group.domains):
            errors.append(f"Dòng {line_no}: {domain} trong header {group.order_id} chưa có giá đọc được")
    if not groups:
        errors.append("Không tìm thấy mã đơn DM trong danh sách gốc")
    for g in groups:
        if not g.domains:
            errors.append(f"{g.order_id}: không đọc được domain nào")
        if g.provider == "UNKNOWN":
            errors.append(f"{g.order_id}: chưa nhận diện được nhà cung cấp")
    if len({g.provider for g in groups}) > 1:
        errors.append("Danh sách gốc có nhiều nhà cung cấp — tách riêng từng NCC")
    owners = {}
    for g in groups:
        for item in g.domains:
            owners.setdefault(item.domain, []).append(g.order_id)
    errors += [f"Domain trùng: {k} ({', '.join(v)})" for k, v in owners.items() if len(v) > 1]
    if sum(map(len, owners.values())) > MAX_CART_DOMAINS:
        errors.append(f"Tối đa {MAX_CART_DOMAINS} domain mỗi lượt")
    return groups, errors

PRICE_LABELS = {
    "NAMECHEAP": r"domain registration|sale price",
    "DYNADOT": r"registration|domain registration|register price",
    "GODADDY": r"domain registration|today(?:'s)? price",
    "SPACESHIP": r"registration|domain price",
    "SAV": r"registration", "REGERY": r"registration|domain price",
    "HOSTHONGKONG": r"registration|domain registration",
}
SUMMARY_LABELS = [
    ("subtotal", r"sub\s*total|tạm tính"),
    ("total", r"grand\s*total|order\s*total|total\s+due(?:\s+today)?|amount\s+due|estimated\s+total|total(?:\s+price)?|tổng(?:\s+cộng|\s+thanh toán)?"),
    ("tax", r"tax(?:es)?\s*(?:&|and)\s*fees|tax(?:es)?|vat|fees|thuế(?:\s*&\s*phí)?"),
    ("discount", r"discount|coupon(?:\s+discount)?|promo(?:tional)?\s+discount|giảm giá"),
]
SKIP_LINE = re.compile(r"^(?:renews?\b|renewal\b|regular price\b|list price\b|original price\b|was\b|you save\b|savings\b|\d+\s*(?:years?|yrs?|months?|năm)\b|(?:duration|quantity|qty|period|term)\b)", re.I)
def _labeled(line, pattern):
    m = re.match(r"^(?:" + pattern + r")(?=\s|[:：$₫€£¥]|$)\s*[:：]?\s*", line, re.I)
    return line[m.end():].strip() if m else None

def _cart_heading(line):
    # Copy Cart 7.4.2 always uses the literal "[Provider] Cart" header.
    m = re.fullmatch(r"\[([^\]]+)\]\s*(?:shopping\s+)?cart", line, re.I)
    if m:
        return _prov(m[1]), True
    p = _provider_heading(line)
    if p != "UNKNOWN":
        return p, False
    m = re.fullmatch(r"(" + PROVIDER_RE + r")\s+(?:shopping\s+)?cart", line, re.I)
    if m:
        return _prov(m[1]), False
    return None, False

def parse_cart(text, expected_provider="UNKNOWN", default_currency="USD"):
    lines = [_clip_line(s).replace("**", "") for s in text.splitlines() if _clip_line(s)]
    # Header-only brand detection. Never derive a provider from text inside a domain name.
    header_indices, explicit_headers, brands = set(), [], set()
    for idx, line in enumerate(lines):
        p, explicit = _cart_heading(line)
        if explicit or (p is not None and "." not in line and (idx == 0 or idx == 1 and lines[0].lower().rstrip(":") == "cart")):
            header_indices.add(idx)
            if explicit:
                explicit_headers.append((idx, p))
            if p and p != "UNKNOWN":
                brands.add(p)
    provider = sorted(brands)[0] if len(brands) == 1 else expected_provider
    cart = CartData(provider)
    cart.copy_contract = bool(explicit_headers)
    strict_sections = bool(explicit_headers and any(re.fullmatch(r"domain\s+registration\s*:?", x, re.I) for x in lines))
    if any(p == "UNKNOWN" for _, p in explicit_headers):
        cart.errors.append("NCC trong tiêu đề Copy Cart không được hỗ trợ")
    if len(explicit_headers) > 1:
        cart.errors.append("Có nhiều tiêu đề Copy Cart; chỉ dán một giỏ hàng mỗi lần")
    if len(brands) > 1:
        cart.errors.append("Cart có dấu hiệu của nhiều nhà cung cấp")
    if brands and expected_provider != "UNKNOWN" and brands != {expected_provider}:
        cart.errors.append("Nhà cung cấp Cart không khớp danh sách gốc")
    if not brands:
        cart.warnings.append("Cart không có tên NCC; dùng NCC từ danh sách gốc, cần xác nhận")
    if provider == "UNKNOWN":
        cart.errors.append("Không nhận diện được nhà cung cấp Cart")
    current, candidates, all_amounts, totals, records, pending = None, [], [], {}, [], None
    def finish():
        nonlocal current, candidates
        if current:
            labeled = [r for r in candidates if r[0] == "price"]
            chosen = labeled + [r for r in candidates if r[0] == "bare"]
            icanns = [r for r in candidates if r[0] == "icann"]
            if len(chosen) != 1:
                cart.errors.append(f"{current}: {'không có' if not chosen else 'nhiều'} giá mua rõ ràng")
            if len(icanns) > 1:
                cart.errors.append(f"{current}: nhiều dòng ICANN")
            records.append((current, chosen[0][1] if len(chosen) == 1 else None, icanns[0][1] if len(icanns) == 1 else None))
        current, candidates = None, []
    def put(kind, raw):
        if not MONEY_RE.fullmatch(raw):
            cart.errors.append(f"Không đọc được giá {kind}: {raw[:80]}")
            return
        all_amounts.append(raw)
        if kind in ("price", "bare", "icann") and current:
            candidates.append((kind, raw))
        elif kind == "icann":
            totals.setdefault("global_icann", []).append(raw)
        else:
            totals.setdefault(kind, []).append(raw)
    for idx, line in enumerate(lines):
        if idx in header_indices or (idx == 0 and line.lower().rstrip(":") == "cart"):
            continue
        if pending:
            if MONEY_RE.fullmatch(line):
                if pending != "skip":
                    put(pending, line)
                pending = None
                continue
            if pending != "skip":
                cart.errors.append(f"Thiếu số tiền sau nhãn {pending}")
            pending = None
        # GoDaddy (and similar carts) put this heading BEFORE each domain.
        # It is a section boundary only when the next nonblank line is a domain.
        # When followed by a money line, retain the existing registration-price logic.
        if re.fullmatch(r"domain\s+registration\s*:?", line, re.I) and idx + 1 < len(lines):
            next_domain, next_rest = _domain_line(lines[idx + 1])
            if next_domain and (not next_rest or MONEY_RE.fullmatch(next_rest)):
                finish()
                continue
        # Spaceship 7.4.2 explicitly reports unresolved ICANN. The global fee
        # belongs to the entire cart, never to the last domain above the summary.
        if re.match(r"^ICANN\s*fee\s*\(verify\)\s*:", line, re.I):
            finish()
            cart.errors.append("Spaceship Copy Cart chưa xác minh được tổng phí ICANN; hãy Copy Cart lại hoặc kiểm tra phí thật")
            continue
        unallocated = _labeled(line, r"ICANN\s*fee\s*\(unallocated\)")
        if unallocated is not None:
            finish()
            if provider != "SPACESHIP":
                cart.errors.append("Chỉ Spaceship Copy Cart dùng dòng ICANN fee (unallocated)")
            if unallocated:
                put("global_icann", unallocated)
            else:
                pending = "global_icann"
            cart.warnings.append("Spaceship có ICANN chưa phân bổ theo domain; kiểm tra mức phí thực tế, tool phân bổ theo giá dòng nếu xác nhận")
            continue
        domain, rest = _domain_line(line)
        if domain and (not rest or MONEY_RE.fullmatch(rest)):
            finish()
            current = domain
            if rest:
                put("bare", rest)
            continue
        if domain and rest:
            cart.errors.append(f"Không đọc được dòng Cart của {domain}: {rest[:60]}")
            continue
        if SKIP_LINE.match(line):
            if re.fullmatch(r"(?:renewal|renewal price|regular price|list price|original price|was|you save|savings)\s*:?", line, re.I):
                pending = "skip"
            continue
        summary = next(((kind, _labeled(line, label)) for kind, label in SUMMARY_LABELS if _labeled(line, label) is not None), None)
        if summary:
            finish()
            kind, raw = summary
            if raw:
                put(kind, raw)
            else:
                pending = kind
            continue
        raw = _labeled(line, r"icann(?:\s*fee)?")
        if raw is not None:
            if raw:
                put("icann", raw)
            else:
                pending = "icann"
            continue
        raw = _labeled(line, r"price|current price|registration price|" + PRICE_LABELS.get(provider, r"registration"))
        if current and raw is not None:
            if raw:
                put("price", raw)
            else:
                pending = "price"
            continue
        if current and MONEY_RE.fullmatch(line):
            put("bare", line)
        elif strict_sections or re.search(r"[$₫€£¥]|\b(?:USD|VND|VNĐ|EUR|GBP|HKD|USDT)\b", line, re.I):
            cart.errors.append(f"Dòng Cart không đọc được (dòng {idx+1}): {line[:80]}")
    if pending and pending != "skip":
        cart.errors.append(f"Thiếu số tiền sau nhãn {pending}")
    finish()
    currencies = {_price_currency(v) for v in all_amounts} - {""}
    if len(currencies) > 1:
        cart.errors.append("Cart có nhiều đơn vị tiền tệ; không thể cộng trực tiếp")
    cart.currency = sorted(currencies)[0] if len(currencies) == 1 else default_currency
    if not currencies and all_amounts:
        cart.warnings.append("Cart không ghi đơn vị tiền; đang dùng " + cart.currency + ", cần xác nhận")
    def amount(raw):
        if raw is None:
            return ZERO
        try:
            return parse_price(raw, cart.currency)[0]
        except CartInputError as e:
            cart.errors.append(str(e))
            return ZERO
    for domain, raw, icann in records:
        price, fee = amount(raw), amount(icann)
        if price < 0 or fee < 0:
            cart.errors.append(f"{domain}: giá hoặc ICANN âm")
        cart.items.append(CartItem(domain, price, fee))
    for key, raws in totals.items():
        vals = [amount(raw) for raw in raws]
        if key in ("total", "subtotal") and len(set(vals)) > 1:
            cart.errors.append("Nhiều giá trị " + key + " khác nhau")
        if key == "total":
            cart.total = vals[0]
        elif key == "subtotal":
            cart.subtotal = vals[0]
        elif key in ("tax", "global_icann"):
            if any(v < 0 for v in vals):
                cart.errors.append("Thuế/phí âm")
            cart.tax_fees = (cart.tax_fees or ZERO) + sum(vals, ZERO)
        elif key == "discount":
            cart.discount = sum((abs(v) for v in vals), ZERO)
    if cart.copy_contract and cart.total is None and cart.subtotal is None:
        cart.errors.append("Copy Cart không lấy được Total/Subtotal; kiểm tra trang giỏ và copy lại")
    if not cart.items:
        cart.errors.append("Không đọc được domain nào trong Cart")
    if len(cart.items) > MAX_CART_DOMAINS:
        cart.errors.append(f"Tối đa {MAX_CART_DOMAINS} domain trong Cart")
    cart.errors += [f"Domain trùng trong Cart: {d}" for d, n in Counter(i.domain for i in cart.items).items() if n > 1]
    return cart

def _quantum(cart):
    return D("1") if cart.currency == "VND" else D("0.01")
def _round_money(v, q):
    return v.quantize(q, rounding=ROUND_HALF_UP)
def _distribute(total, weights, q):
    if not weights:
        return {}
    total = _round_money(total, q)
    sign = -1 if total < 0 else 1
    units = int(abs(total) / q)
    denom = sum(weights.values(), ZERO)
    if denom <= 0:
        weights = {d: D(1) for d in weights}
        denom = D(len(weights))
    raw = {k: D(units) * v / denom for k, v in weights.items()}
    allocated = {k: int(v) for k, v in raw.items()}
    left = units - sum(allocated.values())
    for k in sorted(raw, key=lambda d: -(raw[d] - allocated[d]))[:left]:
        allocated[k] += 1
    return {k: D(v) * q * sign for k, v in allocated.items()}
def calculate_prices(cart):
    q = _quantum(cart)
    base = {i.domain: i.price + i.icann for i in cart.items}
    if not base or cart.errors:
        return {}
    nominal = sum(base.values(), ZERO)
    expected = nominal + (cart.tax_fees or ZERO) - cart.discount
    if cart.subtotal is not None:
        items_sum = sum((i.price for i in cart.items), ZERO)
        if cart.subtotal not in {nominal, nominal-cart.discount, items_sum, items_sum-cart.discount, expected}:
            cart.errors.append("Subtotal không khớp giá dòng/ICANN/giảm giá")
    if cart.total is not None:
        payable = cart.total
        if payable != expected:
            if cart.tax_fees is None and payable > expected and cart.subtotal == nominal:
                cart.warnings.append("Total cao hơn subtotal; phân bổ phí chưa ghi nhãn, cần xác nhận")
            else:
                cart.errors.append(f"Total không khớp chi tiết ({payable} so với {expected}); kiểm tra coupon/phụ phí")
    else:
        payable = expected
        if cart.subtotal is not None and cart.copy_contract:
            cart.warnings.append("Copy Cart chỉ xuất Subtotal; đã đối chiếu giá dòng và ICANN/phí, kiểm tra số thực trả trước khi xuất")
        else:
            cart.warnings.append("Cart không có Grand Total; tính từ giá dòng và phí/giảm giá đã đọc")
    if payable < 0:
        cart.errors.append("Tổng tiền âm")
    if cart.errors:
        return {}
    delta = _distribute(payable - nominal, base, q)
    fee = _distribute(cart.extra_fee, {k: D(1) for k in base}, q)
    final = {k: _round_money(v, q) + delta[k] + fee[k] for k, v in base.items()}
    if any(v < 0 for v in final.values()) or sum(final.values(), ZERO) != _round_money(payable + cart.extra_fee, q):
        cart.errors.append("Không cân bằng tổng tiền sau khi phân bổ")
        return {}
    return final
def build_cart(cart_text, groups, fee=0):
    provider = groups[0].provider if groups else "UNKNOWN"
    default = "VND" if provider == "GODADDY" else "USD"
    cart = parse_cart(cart_text, provider, default)
    if fee is not None and str(fee).strip():
        try:
            value, curr = parse_price(fee, "USD")
            if value < 0 or curr != "USD":
                raise CartInputError("Fee Regery phải là USD không âm")
            if value and (cart.provider != "REGERY" or cart.currency != "USD"):
                raise CartInputError("Fee nhập tay chỉ áp dụng Regery (USD)")
            cart.extra_fee = value
        except CartInputError as e:
            cart.errors.append(str(e))
    cart.final_prices = calculate_prices(cart)
    return cart

def cart_rule_snapshot():
    get_config()
    with _cfg_lock:
        if not _cfg.get("verified") or time.monotonic() - _cfg["ts"] >= CFG_TTL:
            return None
        return _cfg["rules"], _cfg["blocks"], _cfg["kw"] or {}
def is_banned_via_mongo(domain, provider, snapshot):
    if snapshot is None:
        return False
    rules, blocks, kw = snapshot
    reg = PROVIDER_DISPLAY.get(provider)
    if reg not in rules:
        return False
    full, last = get_tld_parts(domain)
    return bool(_rule_hit(domain, full, last, rules[reg]) or reg in blocks.get(domain, ()) or _banned_keyword_hit(domain, full, kw.get(reg)))
def step1_banned(groups, snapshot):
    return list(dict.fromkeys(d.domain for g in groups for d in g.domains if is_banned_via_mongo(d.domain, g.provider, snapshot)))
def format_vnd(value):
    return f"{value:,.0f}".replace(",", ".")
def format_usd_unit(value):
    return f"{value:.2f}".replace(".", ",")
def clean_group_name(name):
    # Keep hyphens inside SEO/team names.
    return name.strip()
def prices_for_compare(a, ca, b, cb, report=False):
    if ca == cb == "USD":
        return a, b, "USD", PRICE_DIFF_REPORT_USD if report else PRICE_DIFF_USD
    return (a if ca == "VND" else a*USD_TO_VND, b if cb == "VND" else b*USD_TO_VND, "VND", PRICE_DIFF_REPORT_VND if report else PRICE_DIFF_VND)
def _fmt(v, unit):
    return format_vnd(v) if unit == "VND" else f"{v:.2f}"
def compare(groups, cart, errors, snapshot, ignored=()):
    original = {d.domain: d for g in groups for d in g.domains}
    cart_names = list(dict.fromkeys(i.domain for i in cart.items))
    cart_set = set(cart_names)
    matched = [d for d in original if d in cart_set]
    missing = [d for d in original if d not in cart_set]
    extra = [d for d in cart_names if d not in original]
    banned_all = list(dict.fromkeys(step1_banned(groups, snapshot) + [d for d in cart_names if is_banned_via_mongo(d, cart.provider, snapshot)]))
    banned_cart = [d for d in banned_all if d in cart_names]
    pending = [d for d in banned_cart if d not in ignored]
    blocking = list(errors) + cart.errors
    if snapshot is None:
        blocking.append("Không xác minh được quy tắc cấm trong DB; thử lại trước khi xuất")
    if extra:
        blocking.append("Xóa domain lạ khỏi Cart: " + ", ".join(extra))
    if not matched:
        blocking.append("Không có domain nào khớp với đơn gốc")
    price_zero, price_high, price_diff = [], [], []
    raw_prices = {i.domain:i.price for i in cart.items}
    for domain, p in cart.final_prices.items():
        if p <= 0 or raw_prices[domain] <= 0:
            price_zero.append(domain)
        if p > (PRICE_MAX_VND if cart.currency == "VND" else PRICE_MAX_USD):
            price_high.append(domain)
        if domain in original:
            it = original[domain]
            a,b,unit,threshold = prices_for_compare(it.price,it.currency,p,cart.currency)
            if b-a > threshold:
                price_diff.append({"domain":domain,"orig":_fmt(a,unit),"cart":_fmt(b,unit),"unit":"VNĐ" if unit=="VND" else unit})
    if price_zero:
        blocking.append("Xác minh giá bằng 0 trước khi xuất: " + ", ".join(price_zero))
    warnings = list(cart.warnings)
    if missing:
        warnings.append("Thiếu domain: " + ", ".join(missing))
    if price_high:
        warnings.append("Giá cao: " + ", ".join(price_high))
    if price_diff:
        warnings.append("Chênh lệch giá: " + ", ".join(x["domain"] for x in price_diff))
    summary = dict(provider=PROVIDER_DISPLAY.get(cart.provider,cart.provider),provider_ok=not any("nhà cung cấp" in x.lower() for x in blocking) and cart.provider!="UNKNOWN",
                   matched=matched,missing=missing,extra=extra,banned=banned_all,banned_missing=[d for d in banned_all if d in missing],
                   banned_cart=banned_cart,banned_pending=pending,banned_ignored=bool(banned_cart and not pending),
                   price_zero=price_zero,price_high=price_high,price_diff=price_diff,list_ok=not missing and not extra and not errors,
                   banned_ok=snapshot is not None and not banned_all,rules_verified=snapshot is not None,warn_ok=not blocking and not warnings and not pending,
                   errors=blocking,warnings=warnings)
    return dict(summary=summary,groups=groups,cart=cart,matched=matched,missing=missing,banned_pending=pending)

DEFAULT_TRC20_WALLET = "TRBfqJLUy84t6YvnPGFnju4HnRqgaigZvK"
def clean_wallet(value):
    wallet = re.sub(r"\s+", "", str(value or "")) or DEFAULT_TRC20_WALLET
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if len(wallet)!=34 or not wallet.startswith("T") or any(c not in alphabet for c in wallet):
        raise CartInputError("Địa chỉ ví TRC20 không hợp lệ")
    number = 0
    for c in wallet:
        number = number*58+alphabet.index(c)
    raw = number.to_bytes((number.bit_length()+7)//8,"big")
    if len(raw)!=25 or raw[0]!=0x41 or hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4]!=raw[-4:]:
        raise CartInputError("Checksum ví TRC20 không hợp lệ")
    return wallet
def output_command_1(result,mention,wallet):
    cart = result["cart"]
    groups = OrderedDict()
    for g in result["groups"]:
        for d in g.domains:
            if d.domain in result["matched"]:
                groups.setdefault(clean_group_name(g.group_name) or g.order_id,[]).append(d.domain)
    lines = [f"{mention} cần thanh toán domain cho SEO:",f"* Nhà cung cấp: {result['summary']['provider']}",""]
    for name,domains in groups.items():
        lines += [name,"Domain:"]
        for domain in domains:
            price = cart.final_prices[domain]
            lines.append(f"* {domain} – {format_vnd(price)} VNĐ" if cart.currency=="VND" else f"* {domain} – {format_usd_unit(price)} USD")
        lines.append("")
    total = sum((cart.final_prices[d] for d in result["matched"]),ZERO)
    lines.append("Tổng số tiền thanh toán: "+(f"{format_vnd(total)} VNĐ" if cart.currency=="VND" else "$"+f"{total:.2f}"))
    if cart.provider=="HOSTHONGKONG":
        lines += ["TRC20",clean_wallet(wallet)]
    return "\n".join(lines)
def output_command_2(result):
    cart=result["cart"]
    lines=[result["summary"]["provider"]]
    for g in result["groups"]:
        valid=[d.domain for d in g.domains if d.domain in result["matched"]]
        missing=[d.domain for d in g.domains if d.domain in result["missing"]]
        lines.append(f"{g.order_id} - {g.group_name}")
        if missing:
            # One record for each missing domain: Smart Note 6.9.26 treats each
            # THIẾU line as an item and looks up missing domains in its text.
            lines.extend(("THIẾU" if valid else "THIẾU TẤT CẢ") + f" ({d})" for d in missing)
        lines.extend(f"{d} - {_fmt(cart.final_prices[d],cart.currency)}" for d in valid)
        lines.append("")
    return "\n".join(lines).strip()
def output_lech_gia(result):
    cart=result["cart"]
    blocks=[]
    for g in result["groups"]:
        rows=[]
        for d in g.domains:
            if d.domain not in cart.final_prices:
                continue
            a,b,unit,threshold=prices_for_compare(d.price,d.currency,cart.final_prices[d.domain],cart.currency,True)
            if b-a>threshold:
                label="VNĐ" if unit=="VND" else unit
                rows.append(f"{d.domain} – Giá đề xuất của SEO: {_fmt(a,unit)} -> Giá thực tế: {_fmt(b,unit)} {label}")
        if rows:
            blocks.append("\n".join([clean_group_name(g.group_name) or "SEO",f"Mã đơn: {g.order_id}",*rows]))
    return "Chênh lệch giá\n\n"+"\n\n".join(blocks)+"\n\nnhờ TT, TP kiểm tra và duyệt mua giúp em" if blocks else "Không có domain lệch giá > 20 USD / 460.000 VNĐ."
HISTORY_TTL_SEC = 24 * 60 * 60  # mỗi đề xuất lưu đúng 24 giờ
CART_DEFAULT_MENTION = "@chuot_S8"
def save_cart_history(user,result,output,ds_import):
    try:
        db=get_db()
        if db is None or not user:
            return False
        groups=result["groups"]
        key=hashlib.sha256((output+"\0"+ds_import).encode()).hexdigest()
        now=_now()
        fields=dict(provider=result["summary"]["provider"],order_ids=list(dict.fromkeys(g.order_id for g in groups)),
                    domains=list(dict.fromkeys(d.domain for g in groups for d in g.domains)),seo=list(dict.fromkeys(clean_group_name(g.group_name) for g in groups)),
                    output=output,ds_import=ds_import,created_at=now,expires_at=now+timedelta(seconds=HISTORY_TTL_SEC),
                    ignored_banned=result["summary"]["banned_cart"] if result["summary"]["banned_ignored"] else [])
        db.cart_history.update_one({"user":user,"key":key},{"$set":fields},upsert=True)
        return True
    except Exception:
        log.exception("Không lưu được lịch sử cart checker")
        return False
def _check_text(s):
    lines=["Nhà cung cấp: "+s["provider"],f"Khớp: {len(s['matched'])} | Thiếu: {len(s['missing'])} | Thừa: {len(s['extra'])}"]
    if s["banned"]:
        lines.append("Domain cấm: "+", ".join(s["banned"]))
        if s["banned_ignored"]:
            lines.append("Đã xác nhận bỏ qua các domain cấm đang trong Cart")
    lines += ["LỖI: "+x for x in s["errors"]]
    lines += ["CẢNH BÁO: "+x for x in s["warnings"]]
    return "\n".join(lines)
def cart_operation(original,cart_text,command,mention,fee,wallet,ignored,confirmation,snapshot):
    groups,errors=parse_original_list(original)
    if command=="step1":
        banned=step1_banned(groups,snapshot)
        if snapshot is None:
            errors.append("Không xác minh được quy tắc cấm từ DB")
        domains=list(dict.fromkeys(d.domain for g in groups for d in g.domains if d.domain not in banned))
        provider=groups[0].provider if groups else "UNKNOWN"
        return dict(result="\n".join(domains) if not errors else "\n".join(errors),domains=domains if not errors else [],banned=banned,
                    provider=provider,provider_display=PROVIDER_DISPLAY.get(provider,provider),errors=errors,rules_verified=snapshot is not None,
                    stats={"orders":len(groups),"domains":sum(len(g.domains) for g in groups),"errors":len(errors)},blocked=bool(errors))
    cart=build_cart(cart_text,groups,fee)
    result=compare(groups,cart,errors,snapshot,ignored)
    s=result["summary"]
    response=dict(summary=s,result=_check_text(s),ds_import=None,blocked=False)
    if command=="step2":
        return response
    if command=="lechgia":
        if s["errors"]:
            response["blocked"]=True
        else:
            response["result"]=output_lech_gia(result)
        return response
    expected_import_currency = "VND" if cart.provider == "GODADDY" else "USD"
    if cart.final_prices and cart.currency != expected_import_currency:
        s["errors"].append(f"Smart Note 6.9.26 trả đơn {s['provider']} bằng {expected_import_currency}, nhưng Cart là {cart.currency}. Hãy đổi tiền tệ trên NCC rồi Copy Cart lại; không tự quy đổi tiền thanh toán.")
        s["warn_ok"] = False
        response["result"] = _check_text(s)
    if s["errors"] or result["banned_pending"]:
        response["blocked"]=True
        if result["banned_pending"]:
            response["result"]+="\nXÓA DOMAIN CẤM KHỎI GIỎ HÀNG: "+", ".join(result["banned_pending"])
        return response
    sig=hashlib.sha256(repr((original,cart_text,mention,fee,wallet,sorted(ignored),cart.final_prices,s["warnings"])).encode()).hexdigest()
    if s["warnings"] and confirmation!=sig:
        response.update(blocked=True,confirmation_required=True,confirmation_token=sig)
        return response
    try:
        proposal=output_command_1(result,mention,wallet)
    except CartInputError as e:
        s["errors"].append(str(e))
        response.update(blocked=True,result=_check_text(s))
        return response
    imported=output_command_2(result)
    response.update(result=proposal if command=="1" else imported,ds_import=imported)
    return response,result,proposal


# We will define the HTML string for the cart checker, without the "Banned TLD" modal.
CART_HTML_PAGE = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Domain Cart Checker • SEO Tool</title>
<link rel="icon" href="https://cms.spidyhost.com/uploads/free_domain_management_6d99a63d6a.svg" type="image/svg+xml" />
<style>
  :root {
    --bg: #f1f5f9;
    --card: #ffffff;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --primary: #3b82f6;
    --primary-h: #2563eb;
    --green: #10b981;
    --green-h: #059669;
    --red: #ef4444;
    --red-h: #dc2626;
    --violet: #7c3aed;
    --violet-h: #6d28d9;
    --sky: #0ea5e9;
    --sky-h: #0284c7;
    --purple: #a855f7;
    --purple-h: #9333ea;
    --slate: #64748b;
    --slate-h: #475569;
    --ok: #16a34a;
    --warn: #ea580c;
    --err: #dc2626;
    --radius: 12px;
    --shadow: 0 1px 3px rgba(15,23,42,.08), 0 4px 12px rgba(15,23,42,.04);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
  }
  .app {
    display: grid;
    grid-template-columns: 180px 1fr;
    grid-template-rows: auto 1fr auto;
    min-height: 100vh;
    max-width: 1440px;
    margin: 0 auto;
  }
  header {
    grid-column: 1 / -1;
    padding: 16px 20px 8px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  header h1 {
    margin: 0;
    font-size: 1.45rem;
    font-weight: 700;
  }
  header .badge {
    font-size: .75rem;
    color: var(--muted);
    background: #e2e8f0;
    padding: 4px 10px;
    border-radius: 999px;
  }
  .sidebar {
    padding: 8px 12px 16px 16px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .side-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 14px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .side-card h2 {
    margin: 0 0 4px;
    font-size: .95rem;
    font-weight: 700;
  }
  label.field {
    font-size: .8rem;
    color: var(--muted);
    font-weight: 600;
  }
  select, input[type="text"] {
    width: 100%;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: .9rem;
    background: #fff;
    color: var(--text);
  }
  select:focus, input:focus, textarea:focus {
    outline: 2px solid #93c5fd;
    border-color: var(--primary);
  }
  .btn {
    display: block;
    width: 100%;
    border: 0;
    border-radius: 8px;
    padding: 10px 12px;
    font-size: .9rem;
    font-weight: 700;
    color: #fff;
    cursor: pointer;
    transition: opacity .15s, transform .08s;
  }
  .btn:hover { opacity: .92; }
  .btn:active { transform: scale(.98); }
  .btn:disabled { opacity: .5; cursor: not-allowed; }
  .btn-violet { background: var(--violet); }
  .btn-violet:hover { background: var(--violet-h); }
  .btn-sky { background: var(--sky); }
  .btn-sky:hover { background: var(--sky-h); }
  .btn-green { background: var(--green); }
  .btn-green:hover { background: var(--green-h); }
  .btn-purple { background: var(--purple); }
  .btn-purple:hover { background: var(--purple-h); }
  .btn-red { background: var(--red); }
  .btn-red:hover { background: var(--red-h); }
  .btn-slate { background: var(--slate); }
  .btn-slate:hover { background: var(--slate-h); }
  .btn-orange { background: #ea580c; }
  .btn-orange:hover { background: #c2410c; }
  .btn-sm {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    width: auto;
    padding: 7px 12px;
    font-size: .85rem;
  }
  .main {
    padding: 8px 16px 12px 8px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-height: 0;
  }
  .panels {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    flex: 1;
    min-height: 260px;
  }
  .panel {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }
  .panel-head {
    padding: 10px 14px 6px;
    font-size: .9rem;
    font-weight: 600;
    color: var(--text);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .panel textarea {
    flex: 1;
    width: 100%;
    border: 0;
    resize: none;
    padding: 8px 14px 14px;
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: .9rem;
    line-height: 1.45;
    color: var(--text);
    background: transparent;
    min-height: 200px;
  }
  .check-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 12px 16px;
  }
  .check-card h3 {
    margin: 0 0 8px;
    font-size: .95rem;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 10px;
    align-items: baseline;
    padding: 4px 0;
    font-size: .92rem;
  }
  .row .label { color: var(--muted); font-weight: 600; min-width: 110px; flex-shrink: 0; }
  .row .value { font-weight: 600; word-break: break-word; flex: 1; min-width: 0; }
  .icon { font-weight: 700; margin-left: 4px; }
  .icon.ok { color: var(--ok); }
  .icon.err { color: var(--err); }
  .icon.warn { color: var(--warn); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    background: #fee2e2;
    color: #b91c1c;
    border-radius: 6px;
    padding: 3px 10px;
    font-size: .82rem;
    font-weight: 700;
    cursor: pointer;
    user-select: none;
  }
  .chip:hover { background: #fecaca; }
  .chip.copied {
    background: #dcfce7;
    color: #16a34a;
  }
  .btn-copy-missing {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    margin-left: 6px;
    padding: 3px 10px;
    font-size: .78rem;
    font-weight: 700;
    color: #fff;
    background: var(--sky);
    border: 0;
    border-radius: 6px;
    cursor: pointer;
    vertical-align: middle;
    white-space: nowrap;
  }
  .btn-copy-missing:hover { background: var(--sky-h); }
  .btn-copy-missing:active { transform: scale(.97); }
  .warn-line {
    margin-top: 6px;
    color: var(--err);
    font-size: .85rem;
    font-weight: 600;
  }
  .result-wrap {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    display: flex;
    flex-direction: column;
    min-height: 220px;
    flex: 1;
  }
  .result-head {
    padding: 10px 14px 6px;
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .result-head span { font-size: .9rem; font-weight: 600; }
  #result {
    flex: 1;
    width: 100%;
    border: 0;
    resize: none;
    padding: 8px 14px 14px;
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: .9rem;
    line-height: 1.45;
    min-height: 180px;
  }
  footer {
    grid-column: 1 / -1;
    padding: 8px 20px 14px;
    font-size: .82rem;
    color: var(--muted);
  }
  .toast {
    position: fixed;
    bottom: 24px;
    right: 24px;
    background: #0f172a;
    color: #fff;
    padding: 10px 16px;
    border-radius: 8px;
    font-size: .88rem;
    font-weight: 600;
    opacity: 0;
    pointer-events: none;
    transition: opacity .2s;
    z-index: 200;
  }
  .toast.show { opacity: 1; }
  .chip.yellow { background: #fef3c7; color: #b45309; }
  .chip.yellow:hover { background: #fde68a; }
  .btn-ignore {
    display: inline-flex; align-items: center; margin-left: 6px; padding: 3px 12px;
    font-size: .78rem; font-weight: 700; color: #fff; background: #ea580c;
    border: 0; border-radius: 6px; cursor: pointer; vertical-align: middle;
  }
  .btn-ignore:hover { background: #c2410c; }
  .modal-back {
    position: fixed; inset: 0; background: rgba(15,23,42,.55); z-index: 300;
    display: none; align-items: flex-start; justify-content: center; padding: 4vh 16px;
  }
  .modal-back.show { display: flex; }
  .modal {
    background: var(--card); border-radius: var(--radius); box-shadow: 0 10px 40px rgba(0,0,0,.3);
    width: min(1100px, 100%); max-height: 92vh; display: flex; flex-direction: column;
  }
  .modal-head { display: flex; align-items: center; gap: 10px; padding: 14px 16px; border-bottom: 1px solid var(--border); }
  .modal-head h3 { margin: 0; font-size: 1.05rem; white-space: nowrap; }
  .modal-head input { flex: 1; }
  .modal-x { border: 0; background: transparent; font-size: 1.3rem; cursor: pointer; color: var(--muted); }
  .modal-body { padding: 12px 16px 16px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
  .h-empty { text-align: center; color: var(--muted); padding: 30px 0; }
  .h-card { border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; }
  .h-meta { font-size: .85rem; color: var(--muted); margin-bottom: 8px; display: flex; flex-wrap: wrap; gap: 4px 12px; }
  .h-meta b { color: var(--text); }
  .h-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .h-col-head { display: flex; align-items: center; justify-content: space-between; font-size: .82rem; font-weight: 700; margin-bottom: 4px; }
  .h-col textarea {
    width: 100%; height: 170px; resize: vertical; border: 1px solid var(--border); border-radius: 8px;
    padding: 8px; font-family: Consolas, "Cascadia Code", monospace; font-size: .84rem; line-height: 1.4;
  }
  @media (max-width: 900px) { .h-cols { grid-template-columns: 1fr; } }
  @media (max-width: 900px) {
    .app { grid-template-columns: 1fr; }
    .sidebar { flex-direction: row; flex-wrap: wrap; padding: 8px 12px; }
    .side-card { flex: 1 1 160px; }
    .panels { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="app">
  <header>
    <div style="display:flex; align-items:center; gap: 10px;">
        <a href="/" style="text-decoration:none; color:inherit;"><h1>Domain Cart Checker</h1></a>
        <span class="badge">Web Edition v6 · Cart 2.1.0</span>
    </div>
  </header>

  <aside class="sidebar">
    <div class="side-card">
      <h2>Thao tác</h2>
      <label class="field">Mention</label>
      <select id="mentionSelect">
        <option value="@chuot_S8" selected>@chuot_S8</option>
        <option value="@Pii_S8_003">@Pii_S8_003</option>
        <option value="@bee_s8_01">@bee_s8_01</option>
        <option value="__custom__">Custom...</option>
      </select>
      <input type="text" id="customMention" placeholder="@custom..." disabled />
      <label class="field" for="walletInput">Ví TRC20</label>
      <input type="text" id="walletInput" placeholder="Địa chỉ ví TRC20" autocomplete="off" spellcheck="false"
             value="TRBfqJLUy84t6YvnPGFnju4HnRqgaigZvK" title="Tự lưu, giữ nguyên cho tới khi bạn đổi" />
      <button class="btn btn-violet" data-cmd="step1">🔍 Lọc</button>
      <button class="btn btn-green" data-cmd="1" title="Đối soát, xuất đề xuất và tự chuyển DS import vào Smart Note">💡 Đề xuất</button>
      <button class="btn btn-slate" data-cmd="lechgia">Lệch giá</button>
      <button class="btn btn-slate" id="btnHistory" title="Xem lại các đơn đã đề xuất trong 24 giờ qua">🕘 Lịch sử</button>
      <button class="btn btn-red" id="btnClear">🗑️ Xóa tất cả</button>
    </div>
  </aside>

  <main class="main">
    <div class="panels">
      <div class="panel">
        <div class="panel-head">Danh sách gốc (Input)</div>
        <textarea id="original" placeholder="Dán danh sách gốc (NAMECHEAP / DYNADOT / HOSTHONGKONG / … + DM-xxx)…" spellcheck="false"></textarea>
      </div>
      <div class="panel">
        <div class="panel-head">
          <span>Cart (từ Tampermonkey)</span>
          <label id="feeBox" style="display:none;align-items:center;gap:6px;font-weight:600;font-size:.82rem;color:var(--muted)" title="Fee Regery — sẽ chia đều cho tất cả domain trong cart">
            Fee (USD)
            <input type="text" id="regeryFee" inputmode="decimal" placeholder="0.00" autocomplete="off"
                   style="width:90px;padding:4px 8px;border:1px solid var(--border);border-radius:8px;font-size:.85rem" />
          </label>
        </div>
        <textarea id="cart" placeholder="Dán nội dung cart từ nhà cung cấp…" spellcheck="false"></textarea>
      </div>
    </div>

    <div class="check-card" id="checkPanel">
      <h3>Kết quả Đối soát <span style="font-weight:500;color:var(--muted);font-size:.85rem">(click domain để copy)</span></h3>
      <div class="row">
        <div class="label">Nhà cung cấp:</div>
        <div class="value" id="provValue">— <span class="icon" id="provIcon"></span></div>
      </div>
      <div class="row">
        <div class="label">Danh sách:</div>
        <div class="value" id="listValue">— <span class="icon" id="listIcon"></span></div>
      </div>
      <div class="row">
        <div class="label">Đuôi cấm (DB):</div>
        <div class="value" id="bannedValue">— <span class="icon" id="bannedIcon"></span></div>
      </div>
      <div class="row">
        <div class="label">Cảnh báo:</div>
        <div class="value" id="warnValue">— <span class="icon" id="warnIcon"></span></div>
      </div>
      <div class="warn-line" id="warnLine"></div>
    </div>

    <div class="result-wrap">
      <div class="result-head">
        <span>Kết quả (Lọc domain / Đề xuất / DS import)</span>
        <button class="btn btn-sm btn-sky" id="btnCopy">📋 Copy kết quả</button>
        <button class="btn btn-sm btn-violet" id="btnBeast" style="display:none" title="Mở Beast Mode với các domain vừa lọc">🦁 Beast Mode</button>
      </div>
      <textarea id="result" placeholder="Kết quả sẽ hiện ở đây…" spellcheck="false"></textarea>
    </div>
  </main>

  <footer id="status">Sẵn sàng · Hotkey: <b>1</b> = Đề xuất · <b>2</b> = DS import · <b>Esc×3</b> = Xóa tất cả</footer>
</div>

<div class="modal-back" id="historyModal">
  <div class="modal" role="dialog" aria-modal="true" aria-label="Lịch sử đề xuất">
    <div class="modal-head">
      <h3>🕘 Lịch sử đề xuất (24 giờ)</h3>
      <input type="text" id="hSearch" placeholder="Tìm domain hoặc mã đơn (DM-…)" autocomplete="off" spellcheck="false" />
      <button class="modal-x" id="hClose" title="Đóng">✕</button>
    </div>
    <div class="modal-body" id="hList"></div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const CART_CSRF = {{ csrf_token|tojson }};
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 1800);
}

function isRegery() {
  return /^\s*\[regery\]\s*cart\s*$/im.test($("#cart").value) || /^\s*(?:\*\*|#\s*)?regery(?:\.com|\s+api)?(?:\*\*)?(?:\s*:)?\s*(?:$|DM-)/im.test($("#original").value) || /^\s*regery\s*$/im.test($("#cart").value);
}
function syncFeeBox() {
  const show = isRegery();
  $("#feeBox").style.display = show ? "inline-flex" : "none";
}
$("#cart").addEventListener("input", syncFeeBox);
$("#original").addEventListener("input", syncFeeBox);

function getFee() {
  return isRegery() ? ($("#regeryFee").value || "").trim() : "";
}

let ignoreBanned = [];
let requestId = 0, busy = false;

const DEFAULT_WALLET = "TRBfqJLUy84t6YvnPGFnju4HnRqgaigZvK";
const WALLET_KEY = "cart_checker_trc20_wallet";
(function initWallet() {
  const el = $("#walletInput");
  try {
    const saved = localStorage.getItem(WALLET_KEY);
    el.value = (saved && saved.trim()) || DEFAULT_WALLET;
  } catch (e) { el.value = DEFAULT_WALLET; }
  const save = () => {
    const v = (el.value || "").replace(/\s+/g, "");
    el.value = v;
    try { localStorage.setItem(WALLET_KEY, v || DEFAULT_WALLET); } catch (e) {}
  };
  el.addEventListener("input", save);
  el.addEventListener("change", () => {
    save();
    if (!el.value) el.value = DEFAULT_WALLET;
    toast("Đã lưu địa chỉ ví");
  });
})();
function getWallet() {
  return ($("#walletInput").value || "").replace(/\s+/g, "") || DEFAULT_WALLET;
}

function getMention() {
  const v = $("#mentionSelect").value;
  if (v === "__custom__") {
    return ($("#customMention").value || "").trim() || "@chuot_S8";
  }
  return v || "@chuot_S8";
}

$("#mentionSelect").addEventListener("change", () => {
  const custom = $("#customMention");
  if ($("#mentionSelect").value === "__custom__") {
    custom.disabled = false;
    custom.focus();
  } else {
    custom.disabled = true;
    custom.value = "";
  }
});

function chipHtml(domains, clsFn) {
  if (!domains || !domains.length) return "";
  return `<div class="chips">${domains.map(d =>
    `<span class="chip ${clsFn ? clsFn(d) : ""}" data-d="${escapeAttr(d)}">${escapeHtml(d)}</span>`
  ).join("")}</div>`;
}

function escapeHtml(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}
function escapeAttr(s) {
  return escapeHtml(s).replace(/"/g, "&quot;");
}

function bindChips(root) {
  root.querySelectorAll(".chip").forEach(el => {
    el.addEventListener("click", async () => {
      const d = el.dataset.d;
      try {
        await navigator.clipboard.writeText(d);
        el.classList.add("copied");
        el.textContent = "✓ " + d;
        toast("Đã copy: " + d);
        setTimeout(() => {
          el.classList.remove("copied");
          el.textContent = d;
        }, 900);
      } catch (e) {
        toast("Không copy được");
      }
    });
  });
}

function resetCheckPanel() {
  $("#provValue").innerHTML = "— <span class=\"icon\" id=\"provIcon\"></span>";
  $("#listValue").innerHTML = "— <span class=\"icon\" id=\"listIcon\"></span>";
  $("#bannedValue").innerHTML = "— <span class=\"icon\" id=\"bannedIcon\"></span>";
  $("#warnValue").innerHTML = "— <span class=\"icon\" id=\"warnIcon\"></span>";
  $("#warnLine").textContent = "";
}

function setInlineIcon(valueId, iconId, text, iconChar, iconClass) {
  const el = $("#" + valueId);
  el.innerHTML = escapeHtml(text) + ` <span class="icon ${iconClass}" id="${iconId}">${iconChar}</span>`;
}

function renderSummary(s) {
  if (!s) {
    resetCheckPanel();
    return;
  }
  setInlineIcon("provValue", "provIcon", s.provider || "—", s.provider_ok ? "✔" : "✘", s.provider_ok ? "ok" : "err");
  const bmSet = new Set(s.banned_missing || []);

  if (s.list_ok) {
    setInlineIcon("listValue", "listIcon", "Khớp hoàn toàn", "✔", "ok");
  } else {
    let html = "";
    if (s.missing && s.missing.length) {
      html += `<span style="margin-right:4px">Thiếu:</span>${chipHtml(s.missing, d => bmSet.has(d) ? "yellow" : "")}`;
      if (s.missing.length > 1) {
        html += ` <button type="button" class="btn-copy-missing" id="btnCopyMissing" title="Copy tất cả domain thiếu (mỗi domain 1 dòng)">📋 Copy thiếu</button>`;
      }
    }
    if (s.extra && s.extra.length) {
      if (html) html += `<span style="margin:0 6px">|</span>`;
      html += `<span style="margin-right:4px">Thừa:</span>${chipHtml(s.extra)}`;
    }
    $("#listValue").innerHTML = (html || "—") + ` <span class="icon err" id="listIcon">✘</span>`;
    bindChips($("#listValue"));
    const btnMiss = $("#btnCopyMissing");
    if (btnMiss && s.missing && s.missing.length > 1) {
      btnMiss.addEventListener("click", async (e) => {
        e.stopPropagation();
        const text = s.missing.join("\n");
        try {
          await navigator.clipboard.writeText(text);
          btnMiss.textContent = "✓ Đã copy";
          toast("Đã copy " + s.missing.length + " domain thiếu");
          setTimeout(() => { btnMiss.textContent = "📋 Copy thiếu"; }, 1200);
        } catch (err) {
          toast("Không copy được");
        }
      });
    }
  }

  if (s.rules_verified === false) {
    setInlineIcon("bannedValue","bannedIcon","Chưa xác minh DB","✘","err");
  } else if (s.banned_ok) {
    setInlineIcon("bannedValue", "bannedIcon", "Không có", "✔", "ok");
  } else {
    const inCart = new Set(s.banned_cart || []);
    const blocking = (s.banned_pending || []).length > 0;
    const cls = d => (s.banned_ignored || !inCart.has(d)) ? "yellow" : "";
    let bh = `<span style="margin-right:4px">Phát hiện:</span>${chipHtml(s.banned, cls)}`;
    if (blocking) {
      bh += ` <button type="button" class="btn-ignore" id="btnIgnoreBanned" title="Bỏ qua và vẫn mua domain cấm">Bỏ qua</button> <span class="icon err" id="bannedIcon">✘</span>`;
    } else {
      bh += ` <span class="icon warn" id="bannedIcon">⚠</span>`;
      if (s.banned_ignored) bh += ` <span style="color:var(--warn);font-size:.8rem;font-weight:600">(đã bỏ qua – vẫn mua)</span>`;
    }
    $("#bannedValue").innerHTML = bh;
    bindChips($("#bannedValue"));
    const btnIgn = $("#btnIgnoreBanned");
    if (btnIgn) btnIgn.addEventListener("click", () => {
      if (confirm("Bỏ qua các domain cấm đang hiển thị? Chỉ xác nhận kiểm tra, chưa xuất đề xuất.")) {
        ignoreBanned = [...new Set([...ignoreBanned, ...(s.banned_pending || [])])]; run("step2");
      }
    });
  }

  const msgs = [];
  const parts = [];
  if (s.extra && s.extra.length) {
    parts.push(`<span style="margin-right:4px">Domain lạ:</span>${chipHtml(s.extra)}`);
    msgs.push("Domain lạ: " + s.extra.join(", "));
  }
  if (s.price_zero && s.price_zero.length) {
    parts.push(`<span style="margin-right:4px">Giá = 0:</span>${chipHtml(s.price_zero)}`);
    msgs.push("Giá = 0: " + s.price_zero.join(", "));
  }
  if (s.price_high && s.price_high.length) {
    parts.push(`<span style="margin-right:4px">Giá cao:</span>${chipHtml(s.price_high)}`);
    msgs.push("Giá cao: " + s.price_high.join(", "));
  }
  if (s.price_diff && s.price_diff.length) {
    const ds = s.price_diff.map(x => x.domain);
    parts.push(`<span style="margin-right:4px">Chênh giá:</span>${chipHtml(ds)}`);
    msgs.push(
      "Chênh giá: " +
      s.price_diff.map(x => `${x.domain} (gốc ${x.orig} → cart ${x.cart} ${x.unit})`).join(", ")
    );
  }

  for (const x of (s.errors || [])) { msgs.push("LỖI: " + x); }
  for (const x of (s.warnings || [])) { msgs.push(x); }
  if (msgs.length && !parts.length) parts.push("Kiểm tra chi tiết bên dưới");
  if (parts.length) {
    $("#warnValue").innerHTML = parts.join(`<span style="margin:0 6px">|</span>`) + ` <span class="icon warn" id="warnIcon">⚠</span>`;
    bindChips($("#warnValue"));
    $("#warnLine").textContent = "⚠  " + msgs.join("  •  ");
  } else {
    setInlineIcon("warnValue", "warnIcon", "Không có", "✔", "ok");
    $("#warnLine").textContent = "";
  }
}

function renderStep1(providerName, banned, errors, stats, verified) {
  resetCheckPanel();
  setInlineIcon("provValue", "provIcon", providerName || "—", errors.length ? "✘" : "✔", errors.length ? "err" : "ok");
  setInlineIcon("listValue","listIcon", (stats.orders || 0)+" đơn · "+(stats.domains || 0)+" domain", errors.length?"✘":"✔",errors.length?"err":"ok");
  if (errors.length) { setInlineIcon("warnValue","warnIcon",errors.length+" lỗi","✘","err"); $("#warnLine").textContent=errors.join(" • "); }
  if (!verified) { setInlineIcon("bannedValue","bannedIcon","Chưa xác minh DB","✘","err"); }
  else if (banned && banned.length) {
    $("#bannedValue").innerHTML = `<span style="margin-right:4px">Phát hiện:</span>${chipHtml(banned)} <span class="icon err" id="bannedIcon">✘</span>`;
    bindChips($("#bannedValue"));
    toast("Phát hiện " + banned.length + " domain cấm");
  } else {
    setInlineIcon("bannedValue", "bannedIcon", "Không có", "✔", "ok");
  }
}

let lastFilteredDomains = [];
let lastProvider = "";

function updateBeastButton(provider, domains) {
  const btn = $("#btnBeast");
  const p = (provider || "").toUpperCase();
  if ((p === "NAMECHEAP" || p === "SAV") && domains && domains.length) {
    lastFilteredDomains = domains;
    lastProvider = p;
    btn.style.display = "inline-flex";
    btn.title = p === "SAV"
      ? "Mở SAV (mỗi domain 1 tab) với các domain vừa lọc"
      : "Mở Namecheap Beast Mode với các domain vừa lọc";
  } else {
    lastFilteredDomains = [];
    lastProvider = "";
    btn.style.display = "none";
  }
}

function setBusy(value) {
  busy = value;
  $$("[data-cmd]").forEach(b => b.disabled = value);
  $("#btnCopy").disabled = value;
  $("#btnBeast").disabled = value;
}
function invalidate(resetOverride=true) {
  requestId++;
  setBusy(false);
  if (resetOverride) ignoreBanned = [];
  $("#result").value = "";
  resetCheckPanel();
  updateBeastButton("", []);
  $("#status").textContent = "Dữ liệu đã thay đổi · cần đối soát lại";
}
for (const id of ["original","cart","regeryFee","customMention","walletInput"]) {
  $( "#"+id ).addEventListener("input", () => invalidate());
}
$("#mentionSelect").addEventListener("change", () => invalidate());
async function run(cmd) {
  if (busy) return;
  const original = $("#original").value.trim(), cart = $("#cart").value.trim();
  if (!original || (cmd !== "step1" && !cart)) { toast("Vui lòng dán dữ liệu cần xử lý"); return; }
  const id = ++requestId;
  const payload = {original, cart, command:cmd, mention:getMention(), fee:getFee(),
                   wallet:getWallet(), ignore_banned:[...ignoreBanned]};
  setBusy(true);
  resetCheckPanel();
  if (cmd === "step1") updateBeastButton("", []);
  $("#result").value = "";
  $("#status").textContent = "Đang xử lý…";
  try {
    const send = async () => {
      const res = await fetch("/api/cart-checker/run", {
        method:"POST", headers:{"Content-Type":"application/json","X-CSRF-Token":CART_CSRF},
        body:JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok || data.error) throw new Error(data.error || "Lỗi xử lý");
      return data;
    };
    let data = await send();
    if (id !== requestId) return;
    if (data.confirmation_required) {
      if (confirm("Cần xác nhận trước khi xuất:\n" + (data.summary.warnings || []).join("\n"))) {
        payload.confirmation = data.confirmation_token;
        data = await send();
        if (id !== requestId) return;
      }
    }
    $("#result").value = data.result || "";
    if (data.summary) renderSummary(data.summary);
    else if (cmd === "step1") {
      renderStep1(data.provider_display,data.banned||[],data.errors||[],data.stats||{},data.rules_verified);
      updateBeastButton(data.provider || "", data.domains || []);
    }
    if (data.blocked) { $("#status").textContent = "Chưa xuất lệnh · kiểm tra lỗi/cảnh báo"; return; }
    if ((cmd === "1" || cmd === "2") && data.ds_import) {
      try {
        const payload = {text:data.ds_import,ts:Date.now()};
        localStorage.setItem("s8_smart_note_import_fill",JSON.stringify(payload));
        window.dispatchEvent(new CustomEvent("s8-fill-import",{detail:payload}));
        toast("Đã đặt DS import vào hàng chờ Smart Note · kiểm tra tab IMPORT");
      } catch (err) { toast("Không chuyển được DS import · hãy copy thủ công"); }
    }
    const labels={step1:"Đã lọc domain",step2:"Đã đối soát", "1":"Đã đối soát và xuất đề xuất","2":"Đã xuất DS import",lechgia:"Đã lọc domain lệch giá"};
    $("#status").textContent = (labels[cmd] || "Xong") + (data.history_saved === false ? " · chưa lưu được lịch sử" : "");
  } catch(e) {
    if(id===requestId){toast(e.message || "Lỗi kết nối server");$("#status").textContent="Lỗi xử lý";}
  } finally { if(id===requestId) setBusy(false); }
}

$$("[data-cmd]").forEach(btn => {
  btn.addEventListener("click", () => run(btn.dataset.cmd));
});

function clearAll() {
  invalidate();
  $("#original").value = "";
  $("#cart").value = "";
  $("#result").value = "";
  $("#regeryFee").value = "";
  syncFeeBox();
  resetCheckPanel();
  updateBeastButton("", []);
  $("#status").textContent = "Đã xóa tất cả · Hotkey: 1 = Đề xuất · 2 = DS import · Esc×3 = Xóa";
  toast("Đã xóa tất cả");
}

$("#btnClear").addEventListener("click", clearAll);

$("#btnCopy").addEventListener("click", async () => {
  const text = $("#result").value.trim();
  if (!text) {
    toast("Không có nội dung để copy");
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    toast("Đã copy kết quả ✓");
    $("#status").textContent = "Đã copy kết quả vào clipboard ✓";
  } catch (e) {
    toast("Không copy được");
  }
});

$("#btnBeast").addEventListener("click", () => {
  if (busy || !lastFilteredDomains.length) {
    toast("Chưa có domain để mở Beast Mode");
    return;
  }
  const p = (lastProvider || "").toUpperCase();
  if (p === "SAV") {
    const domains = lastFilteredDomains.slice();
    const launchId = requestId;
    const total = domains.length;
    let opened = 0;
    let blocked = 0;

    function openOne(idx) {
      if (launchId !== requestId) return;
      if (idx >= total) {
        if (blocked > 0) {
          toast("SAV: mở " + opened + "/" + total + " tab · " + blocked + " bị chặn — cho phép popup cho trang này");
        } else {
          toast("Đã mở SAV · " + opened + " tab (mỗi domain 1 tab)");
        }
        return;
      }
      const url = `https://v2.sav.com/domain?search=${encodeURIComponent(domains[idx])}`;
      const w = window.open(url, "_blank");
      if (w) opened += 1;
      else blocked += 1;
      if (idx === 0 && total > 1) {
        toast("Đang mở tab SAV 1/" + total + "…");
      }
      setTimeout(() => openOne(idx + 1), 500);
    }
    openOne(0);
  } else {
    const joined = lastFilteredDomains.map(d => encodeURIComponent(d)).join("%09");
    const url = `https://www.namecheap.com/domains/registration/results/?domain=${joined}&type=beast`;
    window.open(url, "_blank");
    toast("Đã mở Namecheap Beast Mode (" + lastFilteredDomains.length + " domain)");
  }
});

// ---------- Lịch sử ----------
let historyItems = [];
function historyOpen() { return $("#historyModal").classList.contains("show"); }
function closeHistory() { $("#historyModal").classList.remove("show"); }

async function copyText(text, okMsg) {
  try { await navigator.clipboard.writeText(text); toast(okMsg || "Đã copy ✓"); }
  catch (e) { toast("Không copy được"); }
}

function renderHistory() {
  const q = ($("#hSearch").value || "").trim().toLowerCase();
  const list = $("#hList");
  list.textContent = "";
  const items = historyItems.filter(it => !q
    || (it.domains || []).some(d => d.toLowerCase().includes(q))
    || (it.order_ids || []).some(o => o.toLowerCase().includes(q)));
  if (!items.length) {
    const e = document.createElement("div");
    e.className = "h-empty";
    e.textContent = historyItems.length ? "Không tìm thấy kết quả phù hợp" : "Chưa có đơn nào được đề xuất trong 24 giờ qua";
    list.appendChild(e);
    return;
  }
  const mk = (tag, cls, text) => { const el = document.createElement(tag); if (cls) el.className = cls; if (text != null) el.textContent = text; return el; };
  items.forEach(it => {
    const card = mk("div", "h-card");
    const meta = mk("div", "h-meta");
    const t = new Date(it.created_at);
    const left = Math.max(0, Math.round((new Date(it.expires_at) - Date.now()) / 60000));
    const leftText = left >= 60 ? Math.floor(left / 60) + " giờ " + (left % 60) + " phút" : left + " phút";
    const m1 = mk("span"); m1.append("🕒 ", mk("b", "", t.toLocaleString("vi-VN", {day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"})),  " · còn " + leftText);
    const m2 = mk("span"); m2.append("NCC: ", mk("b", "", it.provider || "—"));
    const m3 = mk("span"); m3.append("Mã đơn: ", mk("b", "", (it.order_ids || []).join(", ")));
    const m4 = mk("span"); m4.append("Domain: ", mk("b", "", (it.domains || []).join(", ")));
    meta.append(m1, m2, m3, m4);
    card.appendChild(meta);

    const cols = mk("div", "h-cols");
    [["💡 Đề xuất", it.output], ["📥 DS import (Smart Note)", it.ds_import]].forEach(([label, val]) => {
      const col = mk("div", "h-col");
      const head = mk("div", "h-col-head");
      head.appendChild(mk("span", "", label));
      const btn = mk("button", "btn btn-sm btn-sky", "📋 Copy");
      btn.type = "button";
      btn.addEventListener("click", () => {
        if (!(val || "").trim()) { toast("Phần này trống"); return; }
        copyText(val, "Đã copy: " + label);
      });
      head.appendChild(btn);
      const ta = mk("textarea");
      ta.readOnly = true; ta.spellcheck = false; ta.value = val || "";
      col.append(head, ta);
      cols.appendChild(col);
    });
    card.appendChild(cols);
    list.appendChild(card);
  });
}

async function openHistory() {
  $("#historyModal").classList.add("show");
  $("#hSearch").value = "";
  $("#hList").textContent = "Đang tải…";
  try {
    const res = await fetch("/api/cart-checker/history", {cache:"no-store",headers:{"X-CSRF-Token":CART_CSRF}});
    const data = await res.json();
    if (!res.ok || data.error) { $("#hList").textContent = data.error || "Không tải được lịch sử"; return; }
    historyItems = data.items || [];
    renderHistory();
    $("#hSearch").focus();
  } catch (e) {
    $("#hList").textContent = "Lỗi kết nối server";
  }
}
$("#btnHistory").addEventListener("click", openHistory);
$("#hClose").addEventListener("click", closeHistory);
$("#historyModal").addEventListener("click", (e) => { if (e.target.id === "historyModal") closeHistory(); });
$("#hSearch").addEventListener("input", renderHistory);

function isTyping() {
  const el = document.activeElement;
  return el && (el.tagName === "TEXTAREA" || el.tagName === "INPUT" || el.isContentEditable);
}
let escCount = 0;
let escTimer = null;
document.addEventListener("keydown", (e) => {
  if (historyOpen()) {                 // popup lịch sử đang mở: Esc chỉ đóng popup, không tính Esc×3
    if (e.key === "Escape") closeHistory();
    return;
  }
  if (e.key === "Escape") {
    escCount += 1;
    if (escTimer) clearTimeout(escTimer);
    escTimer = setTimeout(() => { escCount = 0; }, 800);
    if (escCount >= 3) {
      escCount = 0;
      if (escTimer) clearTimeout(escTimer);
      clearAll();
    }
    return;
  }
  if (isTyping() || busy || e.repeat || e.ctrlKey || e.altKey || e.metaKey) return;
  if (e.key === "1") { e.preventDefault(); run("1"); }
  if (e.key === "2") { e.preventDefault(); run("2"); }
});

</script>
</body>
</html>
"""

@app.route("/cart-checker")
@login_required
def cart_checker():
    if not session.get("csrf"):
        session["csrf"] = secrets.token_hex(32)
    return render_template_string(CART_HTML_PAGE, csrf_token=session["csrf"], history_ttl=HISTORY_TTL_SEC)

cart_limiter = RateLimiter()

def cart_guard(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = session.get("user")
        if not user or not auth_ready() or not session_valid():
            return jsonify(error="Phiên hết hạn, hãy đăng nhập lại"), 401
        if not _csrf_ok(request.headers.get("X-CSRF-Token")):
            return jsonify(error="Phiên không hợp lệ, hãy tải lại trang"), 403
        with cart_limiter._lock:
            now = time.monotonic()
            if len(cart_limiter._prune(user, 60, now)) >= 60:
                return jsonify(error="Thao tác quá nhanh, thử lại sau"), 429
            cart_limiter._hits.setdefault(user, []).append(now)
        return view(*args, **kwargs)
    return wrapper

@app.route("/api/cart-checker/run", methods=["POST"])
@cart_guard
def api_cart_checker_run():
    data = _json_body()
    if data is None:
        return jsonify(error="Dữ liệu JSON không hợp lệ"), 400
    for key in ("original", "cart", "command", "mention", "wallet", "confirmation"):
        if key in data and not isinstance(data[key], str):
            return jsonify(error="Sai kiểu dữ liệu: " + key), 400
    original, cart = data.get("original", ""), data.get("cart", "")
    command = data.get("command", "")
    mention = data.get("mention") or CART_DEFAULT_MENTION
    if command not in ("step1", "step2", "1", "2", "lechgia"):
        return jsonify(error="Lệnh không hợp lệ"), 400
    if not original.strip() or (command != "step1" and not cart.strip()):
        return jsonify(error="Thiếu dữ liệu để xử lý"), 400
    if len(original) > 150000 or len(cart) > 200000:
        return jsonify(error="Dữ liệu quá dài; chia thành nhiều lượt"), 400
    if not re.fullmatch(r"@[A-Za-z0-9_]{1,64}", mention):
        return jsonify(error="Mention không hợp lệ"), 400
    ignored = data.get("ignore_banned", [])
    if not isinstance(ignored, list) or len(ignored)>MAX_CART_DOMAINS or any(not isinstance(x,str) or clean_domain(x)!=x for x in ignored):
        return jsonify(error="Danh sách bỏ qua không hợp lệ"), 400
    fee = data.get("fee", "")
    if not isinstance(fee, (str, int, float)) or isinstance(fee,bool) or len(str(fee)) > 40:
        return jsonify(error="Fee không hợp lệ"), 400
    wallet = data.get("wallet", "")
    if len(wallet)>100:
        return jsonify(error="Ví không hợp lệ"), 400
    try:
        response = cart_operation(original, cart, command, mention, fee, wallet, ignored, data.get("confirmation",""), cart_rule_snapshot())
        if isinstance(response, tuple):
            response, result, proposal = response
            response["history_saved"] = save_cart_history(session.get("user"), result, proposal, response["ds_import"])
        return jsonify(response)
    except (CartInputError, InvalidOperation) as e:
        return jsonify(error="Dữ liệu Cart không hợp lệ; kiểm tra định dạng giá"), 400
    except Exception:
        log.exception("Error in cart checker run API")
        return jsonify(error="Lỗi xử lý Cart Checker, vui lòng thử lại"), 500


@app.route("/api/cart-checker/history", methods=["GET"])
@cart_guard
def api_cart_checker_history():
    db = get_db()
    if db is None:
        return jsonify(error="Chưa kết nối được database"), 503
    try:
        now = _now()
        cur = (db.cart_history.find({"user": session.get("user"), "expires_at": {"$gt": now}})
               .sort("created_at", -1).limit(200))
        items = [{
            "id": str(d["_id"]),
            "provider": d.get("provider", ""),
            "order_ids": d.get("order_ids", []),
            "domains": d.get("domains", []),
            "seo": d.get("seo", []),
            "output": d.get("output", ""),
            "ds_import": d.get("ds_import", ""),
            "created_at": _iso(d.get("created_at")),
            "expires_at": _iso(d.get("expires_at")),
        } for d in cur]
    except PyMongoError:
        log.exception("Đọc lịch sử cart checker lỗi")
        return jsonify(error="Không đọc được lịch sử"), 500
    resp = jsonify(items=items)
    resp.headers["Cache-Control"] = "no-store"
    return resp


if __name__ == "__main__":
    # Tạo hash mật khẩu cho APP_USERS:  python app.py hash   (hoặc: python app.py hash "mat-khau")
    if len(sys.argv) >= 2 and sys.argv[1] == "hash":
        pw = sys.argv[2] if len(sys.argv) >= 3 else getpass.getpass("Mật khẩu: ")
        print(generate_password_hash(pw))
        sys.exit(0)
    port = _int_env("PORT", 5000)
    app.run(host="0.0.0.0", port=port)
