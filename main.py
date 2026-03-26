# main.py - RoadLens (ИСПРАВЛЕНО: favicon absolute path)
# Запуск: uvicorn main:app --reload

import os, time, io, sqlite3, re
from pathlib import Path
from contextlib import contextmanager
from typing import Optional, Dict, List
from datetime import datetime

from fastapi import FastAPI, Request, Form, UploadFile, File, Query, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from passlib.context import CryptContext
from starlette.middleware.sessions import SessionMiddleware
from PIL import Image

# ================= НАСТРОЙКИ =================
BASE_DIR = Path(__file__).resolve().parent
app = FastAPI(title="RoadLens")
app.add_middleware(SessionMiddleware, secret_key="roadlens_secret_key_change_in_prod")

DATABASE = BASE_DIR / "site.db"
UPLOAD_DIR = BASE_DIR / "uploads"
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

for d in [UPLOAD_DIR, STATIC_DIR, TEMPLATES_DIR]:
    d.mkdir(parents=True, exist_ok=True)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# ================= КАТЕГОРИИ =================
CATEGORIES = [
    {"slug": "поезда", "name": "Поезда", "icon": "🚄", "color": "#2563eb"},
    {"slug": "метро", "name": "Метро", "icon": "🚇", "color": "#dc2626"},
    {"slug": "автобусы", "name": "Автобусы", "icon": "🚌", "color": "#2563eb"},
    {"slug": "троллейбусы", "name": "Троллейбусы", "icon": "🚎", "color": "#dc2626"},
    {"slug": "трамваи", "name": "Трамваи", "icon": "🚊", "color": "#2563eb"},
    {"slug": "другое", "name": "Другое", "icon": "📦", "color": "#2563eb"},
]
CAT_SLUGS = [c["slug"] for c in CATEGORIES]


def get_category(slug: str):
    return next((c for c in CATEGORIES if c["slug"] == slug), CATEGORIES[0])


# ================= БЕЗОПАСНОСТЬ =================
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def hash_password(p): return pwd_context.hash(p)


def verify_password(p, h):
    try:
        return pwd_context.verify(p, h)
    except:
        return False


# ================= RATE LIMITING =================
login_attempts = {}
MAX_ATTEMPTS, LOCKOUT_TIME = 5, 300


def check_rate_limit(ip):
    now = time.time()
    if ip not in login_attempts: login_attempts[ip] = {"count": 0, "locked_until": 0}
    a = login_attempts[ip]
    if a["locked_until"] > now: return False, f"🔒 Попробуйте через {int(a['locked_until'] - now)} сек."
    if now - a.get("last_attempt", 0) > 60: a["count"] = 0
    if a["count"] >= MAX_ATTEMPTS: a["locked_until"] = now + LOCKOUT_TIME; return False, "🚫 Много попыток"
    a["count"] += 1;
    a["last_attempt"] = now
    return True, ""


def reset_login_attempts(ip): login_attempts.pop(ip, None)


# ================= БАЗА ДАННЫХ =================
def init_db():
    with sqlite3.connect(str(DATABASE)) as conn:
        c = conn.cursor()
        c.execute(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL)")
        c.execute(
            "CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL, image TEXT, category TEXT DEFAULT 'автобусы', owner_id INTEGER NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE)")
        c.execute(
            "CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, content TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)")
        try:
            c.execute("ALTER TABLE posts ADD COLUMN category TEXT DEFAULT 'автобусы'")
        except:
            pass
        c.execute("UPDATE posts SET category = 'автобусы' WHERE category IS NULL OR category = ''")
        conn.commit()


init_db()


@contextmanager
def get_db():
    conn = sqlite3.connect(str(DATABASE));
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def dict_row(r): return dict(r) if r else None


def dict_rows(rs): return [dict(r) for r in rs]


# ================= ФОРМАТИРОВАНИЕ ДАТЫ (БЕЗОПАСНОЕ) =================
def format_date_ru(ts):
    """Форматирует дату в 'ДД.ММ.ГГГГ ЧЧ:ММ', безопасно обрабатывает None"""
    if not ts: return datetime.now().strftime("%d.%m.%Y %H:%M")
    try:
        if isinstance(ts, str) and re.match(r'\d{4}-\d{2}-\d{2}', ts):
            dt = datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")
            return dt.strftime("%d.%m.%Y %H:%M")
        if isinstance(ts, datetime): return ts.strftime("%d.%m.%Y %H:%M")
        return str(ts)[:16].replace("-", ".").replace("T", " ")
    except:
        return datetime.now().strftime("%d.%m.%Y %H:%M")


# ================= ПОЛЬЗОВАТЕЛИ =================
def get_user_by_id(db, uid): return dict_row(db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone())


def get_user_by_username(db, u): return dict_row(db.execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone())


def create_user(db, u, p): cur = db.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                                            (u, p)); db.commit(); return cur.lastrowid


def update_user(db, uid, username=None, password=None):
    if username: db.execute("UPDATE users SET username = ? WHERE id = ?", (username, uid))
    if password: db.execute("UPDATE users SET password = ? WHERE id = ?", (password, uid))
    db.commit()


# ================= ПОСТЫ =================
def _build_posts_query(base, user_id=None, category=None, search=None):
    params, cond = [], []
    if user_id: cond.append("posts.owner_id = ?"); params.append(user_id)
    if category and category in CAT_SLUGS: cond.append("posts.category = ?"); params.append(category)
    if search and len(search.strip()) >= 2: cond.append("(posts.title LIKE ? OR posts.content LIKE ?)"); params.extend(
        [f"%{search}%", f"%{search}%"])
    where = " WHERE " + " AND ".join(cond) if cond else ""
    return base + where + " ORDER BY posts.id DESC", params


def _enrich_post(post):
    if post:
        post["created_at_formatted"] = format_date_ru(post.get("created_at"))
        post["category_info"] = get_category(post.get("category", "автобусы"))
    return post


def get_all_posts(db, category=None, search=None):
    base = "SELECT posts.*, users.username as author_name FROM posts LEFT JOIN users ON posts.owner_id = users.id"
    sql, params = _build_posts_query(base, category=category, search=search)
    posts = dict_rows(db.execute(sql, params).fetchall())
    for p in posts: _enrich_post(p); p["comments"] = get_comments_by_post(db, p["id"])
    return posts


def get_posts_by_user(db, uid, category=None, search=None):
    base = "SELECT posts.*, users.username as author_name FROM posts LEFT JOIN users ON posts.owner_id = users.id"
    sql, params = _build_posts_query(base, user_id=uid, category=category, search=search)
    posts = dict_rows(db.execute(sql, params).fetchall())
    for p in posts: _enrich_post(p); p["comments"] = get_comments_by_post(db, p["id"])
    return posts


def get_posts_grouped_by_category(db, category=None, search=None):
    posts = get_all_posts(db, category=category, search=search)
    grouped = {c["slug"]: [] for c in CATEGORIES}
    for p in posts:
        slug = p.get("category", "автобусы")
        if slug in grouped: grouped[slug].append(p)
    return grouped


def get_post_by_id(db, pid):
    cur = db.execute(
        "SELECT posts.*, users.username as author_name FROM posts LEFT JOIN users ON posts.owner_id = users.id WHERE posts.id = ?",
        (pid,))
    post = dict_row(cur.fetchone())
    return _enrich_post(post) if post else None


def create_post(db, title, content, image, owner_id, category):
    if category not in CAT_SLUGS: category = "автобусы"
    cur = db.execute("INSERT INTO posts (title, content, image, owner_id, category) VALUES (?, ?, ?, ?, ?)",
                     (title, content, image, owner_id, category))
    db.commit();
    return cur.lastrowid


def update_post(db, pid, title, content, category, image=None):
    if category not in CAT_SLUGS: category = "автобусы"
    if image:
        db.execute("UPDATE posts SET title=?, content=?, category=?, image=? WHERE id=?",
                   (title, content, category, image, pid))
    else:
        db.execute("UPDATE posts SET title=?, content=?, category=? WHERE id=?", (title, content, category, pid))
    db.commit()


def delete_post(db, pid):
    post = dict_row(db.execute("SELECT id, image, owner_id FROM posts WHERE id = ?", (pid,)).fetchone())
    db.execute("DELETE FROM posts WHERE id = ?", (pid,))
    db.commit()
    return post


# ================= КОММЕНТАРИИ =================
def get_comments_by_post(db, pid):
    cur = db.execute(
        "SELECT comments.*, users.username as author_name FROM comments LEFT JOIN users ON comments.user_id = users.id WHERE comments.post_id = ? ORDER BY comments.created_at ASC",
        (pid,))
    comments = dict_rows(cur.fetchall())
    for c in comments: c["created_at_formatted"] = format_date_ru(c.get("created_at"))
    return comments


def create_comment(db, pid, uid, content):
    content = content.strip()
    if not content or len(content) > 500: return None
    cur = db.execute("INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)", (pid, uid, content));
    db.commit()
    return cur.lastrowid


def delete_comment(db, cid, uid):
    c = dict_row(db.execute(
        "SELECT c.*, p.owner_id as post_owner FROM comments c JOIN posts p ON c.post_id = p.id WHERE c.id = ?",
        (cid,)).fetchone())
    if not c or (c["user_id"] != uid and c["post_owner"] != uid): return False
    db.execute("DELETE FROM comments WHERE id = ?", (cid,));
    db.commit()
    return True


# ================= 🔥 ОБРАБОТКА ФОТО =================
def process_image(data: bytes, max_width: int = 800, max_height: int = 600) -> bytes:
    if not data: raise ValueError("Пустые данные")
    try:
        img = Image.open(io.BytesIO(data))
        if img.mode in ("RGBA", "P", "LA"):
            img = img.convert("RGB")
        elif img.mode != "RGB":
            img = img.convert("RGB")
        ow, oh = img.size
        ratio = min(max_width / ow, max_height / oh, 1.0)
        img = img.resize((int(ow * ratio), int(oh * ratio)), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=85, optimize=True, progressive=True)
        buf.seek(0)
        return buf.getvalue()
    except Exception as e:
        print(f"⚠️ Ошибка фото: {e}")
        raise ValueError(f"Не удалось обработать: {e}")


# ================= ВСПОМОГАТЕЛЬНЫЕ =================
def get_current_user(req):
    uid = req.session.get("user_id")
    if not uid: return None
    if req.session.get("expires") and time.time() > req.session["expires"]: req.session.clear(); return None
    try:
        with get_db() as db:
            return get_user_by_id(db, int(uid))
    except:
        return None


def require_login(req):
    u = get_current_user(req)
    return u if u else RedirectResponse("/login", status_code=303)


def can_edit(post, user): return user and post and post["owner_id"] == user["id"]


# ================= 🔥 HTML ШАБЛОН (БЕЗОПАСНЫЙ) =================
def render_home_html(req, user, posts_grouped, categories, current_category, search_query):
    cat_options = "".join([f'<option value="{c["slug"]}">{c["icon"]} {c["name"]}</option>' for c in categories])
    cat_buttons = f'<a href="/" class="cat-btn {"active" if not current_category else ""}">🌐 Все</a>'
    for cat in categories:
        active = "active" if current_category == cat["slug"] else ""
        red_class = "red" if cat["color"] == "#dc2626" else ""
        cat_buttons += f'<a href="/?category={cat["slug"]}" class="cat-btn {red_class} {active}">{cat["icon"]} {cat["name"]}</a>'

    posts_html = ""
    for cat_slug, posts in posts_grouped.items():
        if not posts: continue
        cat_info = next((c for c in categories if c["slug"] == cat_slug), categories[0])
        red_class = "red" if cat_info["color"] == "#dc2626" else ""
        posts_html += f'<div class="category-section" id="cat-{cat_slug}"><div class="category-header {red_class}"><span>{cat_info["icon"]}</span><span>{cat_info["name"]}</span><span style="font-size:0.9rem;opacity:0.8">({len(posts)})</span></div>'
        for post in posts:
            post_red = "red" if post.get("category_info", {}).get("color") == "#dc2626" else ""
            comments_html = ""
            for c in post.get("comments", []):
                del_btn = ""
                if user and (user["id"] == c.get("user_id") or user["id"] == post.get("owner_id")):
                    del_btn = f'<form action="/comment/{c.get("id")}/delete" method="post" style="display:inline;margin-left:0.5rem" onsubmit="return confirm(\'Удалить комментарий?\')"><button style="background:none;border:none;color:#dc2626;cursor:pointer">✕</button></form>'
                comments_html += f'<div class="comment {post_red}"><div class="comment-header"><span class="comment-author">{c.get("author_name", "Аноним")}</span><span><span class="comment-date">{c.get("created_at_formatted", "")}</span>{del_btn}</span></div><div>{c.get("content", "")}</div></div>'
            if user:
                comments_html += f'<form class="comment-form" action="/post/{post.get("id")}/comment" method="post"><input type="text" name="content" placeholder="Написать комментарий..." required maxlength="500"><button type="submit" class="btn btn-primary btn-sm">➤</button></form>'
            else:
                comments_html += f'<small style="color:var(--text-muted);display:block;margin-top:0.5rem"><a href="/login">Войдите</a>, чтобы комментировать</small>'

            edit_btn = f'<a href="/post/{post.get("id")}/edit" class="btn btn-sm edit">✏️ Ред.</a>' if user and user[
                "id"] == post.get("owner_id") else ""
            del_btn = f'<form action="/post/{post.get("id")}/delete" method="post" style="display:inline" onsubmit="return confirm(\'Удалить этот пост?\')"><button class="btn btn-sm btn-danger">🗑️</button></form>' if user and \
                                                                                                                                                                                                                         user[
                                                                                                                                                                                                                             "id"] == post.get(
                "owner_id") else ""
            img_tag = f'<img src="{post.get("image")}" alt="Фото" class="post-image" loading="lazy" onclick="window.open(this.src)">' if post.get(
                "image") else ""

            created_at_raw = post.get("created_at", "")
            created_at_formatted = post.get("created_at_formatted", datetime.now().strftime("%d.%m.%Y %H:%M"))

            posts_html += f'''<article class="post-card {post_red}" id="post-{post.get("id")}">
                <div class="post-meta">
                    <span class="post-author">👤 {post.get("author_name", "Аноним")}</span>
                    <span class="post-date" title="{created_at_raw}">📅 {created_at_formatted}</span>
                </div>
                <h3 class="post-title">{post.get("title", "Без заголовка")}</h3><div class="post-content">{post.get("content", "")}</div>{img_tag}
                <div class="post-actions"><button class="btn btn-sm" onclick="toggleComments({post.get("id", 0)})">💬 ({len(post.get("comments", []))})</button>{edit_btn}{del_btn}</div>
                <div id="comments-{post.get("id")}" class="comments-section" style="display:none">{comments_html}</div></article>'''
        posts_html += '</div>'

    if not posts_html:
        reg_link = '<p style="margin-top:1rem"><a href="/register">✨ Зарегистрируйтесь</a></p>' if not user else ""
        posts_html = f'<div class="empty"><h3 style="color:var(--blue);margin-bottom:0.5rem">🤷 Постов пока нет</h3><p>Будьте первым — создайте пост!</p>{reg_link}</div>'

    form_html = ""
    if user:
        form_html = f'''<div class="create-post"><h3>📝 Новый пост</h3><form action="/post" method="post" enctype="multipart/form-data" id="createForm">
            <div class="form-group"><label>Заголовок</label><input type="text" name="title" class="form-control" required></div>
            <div class="form-group"><label>Категория</label><select name="category" class="form-control">{cat_options}</select></div>
            <div class="form-group"><label>Текст</label><textarea name="content" class="form-control" required></textarea></div>
            <div class="form-group"><label>📷 Фото</label><input type="file" name="file" id="fileInput" accept="image/*" class="form-control" onchange="previewImage(this)"><img id="preview" style="max-height:150px;margin-top:0.5rem;display:none;border-radius:8px"></div>
            <button type="submit" class="btn btn-primary">🚀 Опубликовать</button></form></div>'''

    if user:
        auth_html = f'''<div class="auth-links"><span style="color:white;font-weight:500">👋 {user.get("username", "Пользователь")}</span>
            <a href="/posts">📋 Мои посты</a><a href="/profile">⚙️ Профиль</a><a href="/logout" class="logout">🚪 Выйти</a></div>'''
    else:
        auth_html = '<div class="auth-links"><a href="/login">🔐 Войти</a><a href="/register" style="background:white;color:var(--blue);font-weight:600">✨ Регистрация</a></div>'

    search_clear = '' if not search_query else '<a href="/" class="btn" style="background:#e2e8f9;color:var(--text)">✕</a>'

    css = """
        :root{--blue:#2563eb;--blue-dark:#1d4ed8;--blue-light:rgba(37,99,235,0.1);--red:#dc2626;--red-dark:#b91c1c;--red-light:rgba(220,38,38,0.1);--bg:linear-gradient(135deg,#1e3a8a 0%,#7f1d1d 50%,#1e3a8a 100%);--card:rgba(255,255,255,0.95);--text:#1e293b;--text-muted:#64748b;--border:rgba(255,255,255,0.2);--shadow:0 8px 32px rgba(0,0,0,0.3)}
        *{box-sizing:border-box;margin:0;padding:0}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;padding-bottom:40px;min-height:100vh;background-attachment:fixed}
        header{background:rgba(30,58,138,0.9);backdrop-filter:blur(10px);padding:1rem 0;position:sticky;top:0;z-index:100;box-shadow:var(--shadow);border-bottom:1px solid var(--border)}
        .container{max-width:900px;margin:0 auto;padding:0 1rem}.header-content{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:1rem}
        .logo{font-size:1.5rem;font-weight:bold;color:white;text-decoration:none;display:flex;align-items:center;gap:0.5rem}.logo:hover{opacity:0.9}
        .auth-links{display:flex;gap:0.75rem;align-items:center}.auth-links a{color:white;text-decoration:none;font-weight:500;padding:0.4rem 0.8rem;border-radius:6px;transition:0.2s}.auth-links a:hover{background:rgba(255,255,255,0.15)}.auth-links a.logout{background:var(--red)}.auth-links a.logout:hover{background:var(--red-dark)}
        .controls{margin:1.5rem 0;display:flex;flex-direction:column;gap:1rem}.search-box{display:flex;gap:0.5rem}.search-box input{flex:1;padding:0.75rem 1rem;border:2px solid var(--border);border-radius:8px;font-size:1rem;background:rgba(255,255,255,0.9);transition:0.2s}.search-box input:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-light)}
        .search-box button{padding:0.75rem 1.25rem;background:var(--blue);color:white;border:none;border-radius:8px;font-weight:500;cursor:pointer;transition:0.2s}.search-box button:hover{background:var(--blue-dark)}
        .categories{display:flex;gap:0.5rem;overflow-x:auto;padding-bottom:0.5rem;scrollbar-width:none}.categories::-webkit-scrollbar{display:none}
        .cat-btn{padding:0.5rem 1rem;background:var(--card);border:2px solid var(--border);border-radius:20px;white-space:nowrap;cursor:pointer;font-size:0.9rem;transition:0.2s;display:flex;align-items:center;gap:0.4rem;color:var(--text);text-decoration:none;font-weight:500}.cat-btn:hover{border-color:var(--blue);color:var(--blue)}.cat-btn.active{background:var(--blue);color:white;border-color:var(--blue);box-shadow:0 2px 4px rgba(37,99,235,0.3)}.cat-btn.red{border-color:var(--red);color:var(--red)}.cat-btn.red.active{background:var(--red);color:white;border-color:var(--red)}
        .create-post{background:var(--card);border-radius:12px;padding:1.5rem;margin-bottom:2rem;border-left:4px solid var(--blue);box-shadow:var(--shadow);backdrop-filter:blur(10px)}.create-post h3{color:var(--blue);margin-bottom:1rem;display:flex;align-items:center;gap:0.5rem}
        .form-group{margin-bottom:1rem}.form-group label{display:block;margin-bottom:0.5rem;font-weight:500;font-size:0.9rem;color:var(--text-muted)}
        .form-control{width:100%;padding:0.75rem;border:2px solid var(--border);border-radius:8px;font-size:1rem;transition:0.2s;background:white}.form-control:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-light)}textarea.form-control{min-height:100px;resize:vertical}
        .btn{display:inline-block;padding:0.6rem 1.25rem;border-radius:8px;text-decoration:none;font-weight:500;cursor:pointer;border:none;transition:0.2s;font-size:0.95rem}.btn-primary{background:var(--blue);color:white}.btn-primary:hover{background:var(--blue-dark);transform:translateY(-1px)}.btn-danger{background:var(--red);color:white}.btn-danger:hover{background:var(--red-dark);transform:translateY(-1px)}.btn-sm{padding:0.35rem 0.75rem;font-size:0.85rem}
        .category-section{margin-bottom:2.5rem}.category-header{display:flex;align-items:center;gap:0.5rem;font-size:1.25rem;font-weight:bold;margin-bottom:1rem;padding:0.75rem 1rem;border-radius:8px;background:var(--card);border-left:4px solid var(--blue);box-shadow:var(--shadow);backdrop-filter:blur(10px)}.category-header.red{border-left-color:var(--red)}
        .post-card{background:var(--card);border-radius:12px;padding:1.25rem;margin-bottom:1rem;border:1px solid var(--border);transition:0.2s;border-left:4px solid var(--blue);box-shadow:var(--shadow);backdrop-filter:blur(10px)}.post-card:hover{box-shadow:0 12px 40px rgba(0,0,0,0.4);transform:translateY(-2px)}.post-card.red{border-left-color:var(--red)}
        .post-meta{display:flex;justify-content:space-between;align-items:center;font-size:0.85rem;color:var(--text-muted);margin-bottom:0.75rem;flex-wrap:wrap;gap:0.5rem}.post-author{font-weight:500;color:var(--blue)}.post-date{background:var(--blue-light);color:var(--blue-dark);padding:0.25rem 0.75rem;border-radius:6px;font-family:monospace;font-weight:500}.post-card.red .post-date{background:var(--red-light);color:var(--red-dark)}
        .post-title{font-size:1.2rem;font-weight:600;margin-bottom:0.5rem;color:var(--text)}.post-content{color:#475569;margin-bottom:1rem;white-space:pre-wrap}.post-image{max-width:100%;border-radius:8px;margin:0.5rem 0;display:block;cursor:zoom-in;transition:0.2s}.post-image:hover{opacity:0.95}
        .post-actions{display:flex;gap:0.5rem;border-top:1px solid var(--border);padding-top:0.75rem;flex-wrap:wrap}.post-actions .btn{background:#f1f5f9;color:var(--text)}.post-actions .btn:hover{background:#e2e8f0}.post-actions .btn.edit{background:#fff7ed;color:#c2410c}.post-actions .btn.edit:hover{background:#fed7aa}
        .comments-section{margin-top:1rem;padding-top:1rem;border-top:2px dashed var(--border)}.comment{background:rgba(255,255,255,0.8);padding:0.75rem 1rem;border-radius:8px;margin-bottom:0.5rem;font-size:0.95rem;border-left:3px solid var(--blue)}.comment.red{border-left-color:var(--red)}
        .comment-header{display:flex;justify-content:space-between;font-size:0.8rem;color:var(--text-muted);margin-bottom:0.25rem;align-items:center}.comment-author{font-weight:600;color:var(--blue)}.comment-date{font-family:monospace}.comment-form{display:flex;gap:0.5rem;margin-top:0.75rem}.comment-form input{flex:1;padding:0.5rem 0.75rem;border:2px solid var(--border);border-radius:6px;font-size:0.95rem}.comment-form input:focus{outline:none;border-color:var(--blue)}
        .empty{text-align:center;padding:3rem 2rem;color:var(--text-muted);background:var(--card);border-radius:12px;border:2px dashed var(--border);backdrop-filter:blur(10px)}.empty a{color:var(--blue);font-weight:500}.empty a:hover{color:var(--blue-dark)}
        @media(max-width:600px){.header-content{flex-direction:column;align-items:flex-start}.auth-links{width:100%;justify-content:space-between}.post-meta{flex-direction:column;align-items:flex-start}.post-actions{flex-direction:column}.post-actions .btn{width:100%;text-align:center}}
    """

    js = """
        function previewImage(i){const p=document.getElementById('preview');if(i.files&&i.files[0]){const r=new FileReader();r.onload=e=>{p.src=e.target.result;p.style.display='block'};r.readAsDataURL(i.files[0])}else p.style.display='none'}
        function toggleComments(id){const e=document.getElementById('comments-'+id);e.style.display=(e.style.display==='none'||!e.style.display)?'block':'none';if(e.style.display==='block')e.scrollIntoView({behavior:'smooth',block:'nearest'})}
        document.addEventListener('DOMContentLoaded',()=>{const h=window.location.hash;if(h.startsWith('#post-')){const id=h.replace('#post-','');const c=document.getElementById('comments-'+id);if(c)c.style.display='block';const p=document.getElementById('post-'+id);if(p)p.scrollIntoView({behavior:'smooth',block:'center'})}});
    """

    # 🔥 ИСПРАВЛЕНО: абсолютный data-URI для favicon
    return f'''<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>RoadLens</title><link rel="icon" href="data:,"><style>{css}</style></head><body><header><div class="container header-content"><a href="/" class="logo">🚌 RoadLens</a>{auth_html}</div></header><div class="container"><div class="controls"><form class="search-box" method="get" action="/"><input type="text" name="search" placeholder="🔍 Поиск..." value="{search_query}"><button type="submit">Найти</button>{search_clear}</form><div class="categories">{cat_buttons}</div></div>{form_html}{posts_html}</div><script>{js}</script></body></html>'''


# ================= РОУТЫ =================

@app.get("/favicon.ico", include_in_schema=False)
async def favicon(): return Response(status_code=204)


@app.get("/", response_class=HTMLResponse)
async def home(req: Request, category: Optional[str] = Query(None), search: Optional[str] = Query(None)):
    with get_db() as db: posts_grouped = get_posts_grouped_by_category(db, category=category, search=search)
    return HTMLResponse(content=render_home_html(req, get_current_user(req), posts_grouped, CATEGORIES,
                                                 category if category in CAT_SLUGS else None, search or ""))


@app.get("/register", response_class=HTMLResponse)
async def reg_get(req: Request, next_path: str = "/"):
    return HTMLResponse(content=render_home_html(req, None, {}, CATEGORIES, None, ""))


@app.post("/register")
async def reg_post(req: Request, username: str = Form(), password: str = Form(), next_path: str = Form("/")):
    if len(password) < 4: return RedirectResponse("/register", status_code=303)
    with get_db() as db:
        if get_user_by_username(db, username): return RedirectResponse("/register", status_code=303)
        uid = create_user(db, username, hash_password(password))
    req.session["user_id"] = str(uid)
    return RedirectResponse(next_path if next_path not in ["/login", "/register", "/logout"] else "/", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_get(req: Request, next_path: str = "/"):
    return HTMLResponse(content=render_home_html(req, None, {}, CATEGORIES, None, ""))


@app.post("/login")
async def login_post(req: Request, username: str = Form(), password: str = Form(), remember: str = Form("off"),
                     next_path: str = Form("/")):
    ip = req.client.host if req.client else "unknown"
    ok, msg = check_rate_limit(ip)
    if not ok: return RedirectResponse("/login", status_code=303)
    with get_db() as db:
        user = get_user_by_username(db, username)
    if not user or not verify_password(password, user["password"]): return RedirectResponse("/login", status_code=303)
    reset_login_attempts(ip);
    req.session["user_id"] = str(user["id"])
    if remember == "on": req.session["expires"] = time.time() + 7 * 24 * 60 * 60
    return RedirectResponse(next_path if next_path not in ["/login", "/register", "/logout"] else "/", status_code=303)


@app.get("/logout")
async def logout(req: Request): req.session.clear(); return RedirectResponse("/", status_code=303)


@app.get("/posts", response_class=HTMLResponse)
async def dashboard(req: Request, category: Optional[str] = Query(None), search: Optional[str] = Query(None)):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    with get_db() as db: posts = get_posts_by_user(db, user["id"], category=category, search=search)
    return HTMLResponse(content=render_home_html(req, user, {cat["slug"]: posts for cat in CATEGORIES}, CATEGORIES,
                                                 category if category in CAT_SLUGS else None, search or ""))


@app.get("/profile", response_class=HTMLResponse)
async def profile_get(req: Request):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    return HTMLResponse(content=render_home_html(req, user, {}, CATEGORIES, None, ""))


@app.post("/profile")
async def profile_post(req: Request, username: str = Form(), current_password: str = Form(),
                       new_password: str = Form(""), confirm_password: str = Form("")):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    errors = []
    if not verify_password(current_password, user["password"]): errors.append("❌ Старый пароль неверен")
    if username != user["username"]:
        if len(username) < 3: errors.append("👤 Имя от 3 символов")
        with get_db() as db:
            ex = get_user_by_username(db, username)
            if ex and ex["id"] != user["id"]: errors.append("👤 Имя занято")
    if new_password:
        if len(new_password) < 4:
            errors.append("🔐 Новый пароль от 4 символов")
        elif new_password != confirm_password:
            errors.append("🔐 Пароли не совпадают")
    if errors: return RedirectResponse("/profile", status_code=303)
    with get_db() as db:
        update_user(db, user["id"], username=username if username != user["username"] else None,
                    password=hash_password(new_password) if new_password else None)
    if username != user["username"]: user["username"] = username
    return RedirectResponse("/profile", status_code=303)


@app.get("/post/{post_id}/edit", response_class=HTMLResponse)
async def edit_post_get(req: Request, post_id: int):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    with get_db() as db:
        post = get_post_by_id(db, post_id)
    if not post or not can_edit(post, user): return RedirectResponse("/", status_code=303)
    return HTMLResponse(content=render_home_html(req, user, {}, CATEGORIES, None, ""))


@app.post("/post/{post_id}/edit")
async def edit_post_post(req: Request, post_id: int, title: str = Form(...), content: str = Form(...),
                         category: str = Form("автобусы"), file: Optional[UploadFile] = File(None)):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    with get_db() as db:
        post = get_post_by_id(db, post_id)
    if not post or not can_edit(post, user): return RedirectResponse("/", status_code=303)
    image_url = post.get("image")
    if file and file.filename and file.filename.strip():
        try:
            d = await file.read();
            pd = process_image(d)
            fname = f"{int(time.time())}_{user['id']}.jpg";
            fpath = UPLOAD_DIR / fname
            with open(fpath, "wb") as f:
                f.write(pd)
            image_url = f"/uploads/{fname}"
            if post.get("image") and post["image"] != image_url:
                old = UPLOAD_DIR / post["image"].split("/")[-1]
                if old.exists(): old.unlink()
        except Exception as e:
            print(f"Ошибка фото: {e}")
    with get_db() as db:
        update_post(db, post_id, title.strip(), content.strip(), category, image_url)
    return RedirectResponse("/", status_code=303)


@app.post("/post/{post_id}/comment")
async def add_comment(req: Request, post_id: int, content: str = Form(...)):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    content = content.strip()
    if not content or len(content) > 500: return RedirectResponse(f"/#post-{post_id}", status_code=303)
    with get_db() as db:
        post = get_post_by_id(db, post_id)
        if not post: return RedirectResponse("/", status_code=303)
        create_comment(db, post_id, user["id"], content)
    return RedirectResponse(f"/#post-{post_id}", status_code=303)


@app.post("/comment/{comment_id}/delete")
async def delete_comment_route(req: Request, comment_id: int):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    with get_db() as db: delete_comment(db, comment_id, user["id"])
    return RedirectResponse("/", status_code=303)


@app.post("/post")
async def create_post_route(req: Request, title: str = Form(), content: str = Form(), category: str = Form("автобусы"),
                            file: Optional[UploadFile] = File(None)):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    if category not in CAT_SLUGS: category = "автобусы"
    image_url = None
    if file and file.filename and file.filename.strip():
        try:
            d = await file.read();
            pd = process_image(d)
            fname = f"{int(time.time())}_{user['id']}.jpg";
            fpath = UPLOAD_DIR / fname
            with open(fpath, "wb") as f:
                f.write(pd)
            image_url = f"/uploads/{fname}"
        except Exception as e:
            print(f"⚠️ Ошибка фото: {e}")
    with get_db() as db:
        create_post(db, title.strip(), content.strip(), image_url, user["id"], category)
    return RedirectResponse("/", status_code=303)


@app.post("/post/{post_id}/delete")
async def delete_post_route(req: Request, post_id: int):
    user = require_login(req)
    if isinstance(user, RedirectResponse): return user
    with get_db() as db:
        post = dict_row(db.execute("SELECT id, image, owner_id FROM posts WHERE id = ?", (post_id,)).fetchone())
        if not post or post["owner_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Нет прав на удаление")
        db.execute("DELETE FROM posts WHERE id = ?", (post_id,))
        db.commit()
        if post and post.get("image"):
            img_path = UPLOAD_DIR / post["image"].split("/")[-1]
            if img_path.exists(): img_path.unlink()
    return RedirectResponse("/", status_code=303)


# ================= 🔥 ЛОВУШКА ДЛЯ МУСОРНЫХ ЗАПРОСОВ (В САМОМ КОНЦЕ!) =================
@app.get("/{path:path}")
async def catch_all(path: str):
    if "{{" in path or "}}" in path:
        return Response(status_code=204, content="")
    raise HTTPException(status_code=404, detail="Страница не найдена")


if __name__ == "__main__":
    import uvicorn

    print("🚌 RoadLens: http://127.0.0.1:8000")
    print("✅ Favicon исправлен: data:, вместо относительного пути")
    uvicorn.run(app, host="127.0.0.1", port=8000)