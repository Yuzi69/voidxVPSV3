import os, sys, re, time, shutil, signal, zipfile, sqlite3, secrets, threading, subprocess
from collections import deque
from pathlib import Path
try:
    import psutil
except Exception:
    psutil = None
from flask import Flask, request, session, redirect, jsonify, render_template, abort, Response
from werkzeug.security import generate_password_hash, check_password_hash

BASE = Path(__file__).parent
ON_VERCEL = bool(os.environ.get("VERCEL"))
DATA = Path(os.environ.get("DATA_DIR", "/tmp/voidx" if ON_VERCEL else BASE / "data")).resolve()
PROJ = DATA / "projects"
PROJ.mkdir(parents=True, exist_ok=True)
DB = DATA / "voidx.db"
MAX_ZIP = 15 * 1024 * 1024
REG = os.environ.get("ALLOW_REGISTER", "1") == "1"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_ZIP + 512 * 1024
kf = DATA / ".secret"
if not kf.exists():
    kf.write_text(secrets.token_hex(32))
app.secret_key = os.environ.get("SECRET_KEY") or kf.read_text()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 30)

procs, installing, hist, cache, last = {}, set(), {}, {}, {}
lock = threading.Lock()
ALIAS = {"telegram": "python-telegram-bot", "cv2": "opencv-python-headless", "PIL": "Pillow", "yaml": "pyyaml",
         "bs4": "beautifulsoup4", "dotenv": "python-dotenv", "sklearn": "scikit-learn", "pyrogram": "pyrogram tgcrypto",
         "telethon": "telethon", "flask_cors": "flask-cors", "jwt": "pyjwt", "dateutil": "python-dateutil", "Crypto": "pycryptodome"}


PGURL = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")


class _Cur:
    def __init__(self, cur): self.cur = cur
    def _d(self, r): return None if r is None else dict(zip([d[0] for d in self.cur.description], r))
    def fetchone(self): return self._d(self.cur.fetchone())
    def fetchall(self): return [self._d(r) for r in self.cur.fetchall()]


class _PG:
    def __init__(self):
        import ssl
        from urllib.parse import urlparse, unquote
        import pg8000.dbapi as d
        u = urlparse(PGURL)
        self.c = d.connect(user=unquote(u.username or ""), password=unquote(u.password or ""), host=u.hostname,
                           port=u.port or 5432, database=(u.path or "/postgres").lstrip("/"), ssl_context=ssl.create_default_context())
    def execute(self, sql, params=()):
        cur = self.c.cursor()
        cur.execute(sql.replace("?", "%s"), tuple(params))
        return _Cur(cur)
    def __enter__(self): return self
    def __exit__(self, t, v, tb):
        try:
            self.c.rollback() if t else self.c.commit()
        finally:
            self.c.close()


def db():
    if PGURL: return _PG()
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def init():
    pk = "serial primary key" if PGURL else "integer primary key"
    with db() as c:
        c.execute(f"create table if not exists users(id {pk}, name text unique, pw text, admin integer default 0)")
        c.execute("create table if not exists projects(id text primary key, uid integer, name text, cmd text, want integer default 0, created double precision)")
        au, ap = (os.environ.get("ADMIN_USER") or "").strip().lower(), os.environ.get("ADMIN_PASS")
        if au and ap and not c.execute("select 1 from users where name=?", (au,)).fetchone():
            c.execute("insert into users(name,pw,admin) values(?,?,1)", (au, generate_password_hash(ap)))


def warnings():
    w = []
    if ON_VERCEL and not PGURL: w.append("No database connected, so accounts will not be saved. Add a Postgres DATABASE_URL in the Vercel environment variables.")
    if ON_VERCEL and not os.environ.get("SECRET_KEY"): w.append("Add SECRET_KEY in the Vercel environment variables, otherwise logins will drop.")
    return " ".join(w)

def pdir(p): return PROJ / p
def src(p): return PROJ / p / "app"
def logf(p): return PROJ / p / "console.log"
def port_for(p): return 20000 + int(p, 16) % 20000
def alive(p): return p in procs and procs[p].poll() is None
def log(p, m):
    with open(logf(p), "ab") as f: f.write(("[voidx] " + m + "\n").encode())
def set_want(p, v):
    with db() as c: c.execute("update projects set want=? where id=?", (v, p))
def row(p):
    with db() as c: return c.execute("select * from projects where id=?", (p,)).fetchone()


def detect_cmd(p):
    for n in ("main.py", "app.py", "bot.py", "run.py", "index.py", "server.py", "start.py"):
        if (src(p) / n).exists(): return "python " + n
    fs = sorted(src(p).glob("*.py"))
    return "python " + (fs[0].name if fs else "main.py")


def detect_pkgs(p):
    s = src(p)
    rq = s / "requirements.txt"
    if rq.exists():
        return [l.strip() for l in rq.read_text(errors="ignore").splitlines() if l.strip() and not l.strip().startswith(("#", "-"))]
    mods = set()
    for f in s.rglob("*.py"):
        for m in re.finditer(r"^\s*(?:from|import)\s+([A-Za-z_]\w*)", f.read_text(errors="ignore"), re.M): mods.add(m.group(1))
    local = {f.stem for f in s.rglob("*.py")} | {d.name for d in s.rglob("*") if d.is_dir()}
    return [ALIAS.get(m, m) for m in sorted(mods) if m not in sys.stdlib_module_names and m not in local]


def pkglist(p):
    f = pdir(p) / "packages.txt"
    return f.read_text().split("\n") if f.exists() and f.read_text().strip() else []


def pip_install(p, pk):
    libs = pdir(p) / "libs"
    libs.mkdir(exist_ok=True)
    for x in pk:
        log(p, "installing " + x)
        r = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--upgrade", "--disable-pip-version-check", "--target", str(libs)] + x.split(),
                           capture_output=True, text=True, timeout=900)
        if r.returncode: log(p, "failed: " + x + "\n" + r.stderr[-500:])


def start(p):
    with lock:
        if alive(p): return
        r = row(p)
        if not r: return
        env = {k: v for k, v in os.environ.items() if k not in ("ADMIN_PASS", "ADMIN_USER")}
        env.update(PYTHONPATH=str(pdir(p) / "libs") + os.pathsep + str(src(p)), PYTHONUNBUFFERED="1", PORT=str(port_for(p)))
        cmd = re.sub(r"^python3?\b", sys.executable, r["cmd"])
        lg = logf(p)
        if lg.exists() and lg.stat().st_size > 2_000_000: lg.write_bytes(lg.read_bytes()[-200_000:])
        log(p, "starting: " + r["cmd"])
        out = open(lg, "ab")
        procs[p] = subprocess.Popen(cmd, shell=True, cwd=src(p), env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        last[p] = time.time()


def stop(p):
    pr = procs.get(p)
    if pr and pr.poll() is None:
        try:
            os.killpg(pr.pid, signal.SIGTERM)
            pr.wait(6)
        except Exception:
            try: os.killpg(pr.pid, signal.SIGKILL)
            except Exception: pass
        log(p, "stopped")


def deploy(p):
    installing.add(p)
    try:
        stop(p)
        pk = list(dict.fromkeys(detect_pkgs(p) + [x for x in pkglist(p) if x]))
        (pdir(p) / "packages.txt").write_text("\n".join(pk))
        pip_install(p, pk)
        set_want(p, 1)
        start(p)
    except Exception as e:
        log(p, "deploy error: " + str(e))
    finally:
        installing.discard(p)


def sample(p):
    if not psutil: return
    try:
        root = psutil.Process(procs[p].pid)
        tree = [root] + root.children(recursive=True)
        cpu = sum(cache.setdefault(x.pid, x).cpu_percent(None) for x in tree) / (psutil.cpu_count() or 1)
        mem = sum(x.memory_info().rss for x in tree) / psutil.virtual_memory().total * 100
        hist.setdefault(p, deque(maxlen=60)).append([round(cpu, 1), round(mem, 1)])
    except Exception:
        pass


def watchdog():
    while True:
        time.sleep(5)
        try:
            with db() as c: rows = c.execute("select id,want from projects").fetchall()
            for r in rows:
                p = r["id"]
                if alive(p): sample(p)
                elif r["want"] and p not in installing and time.time() - last.get(p, 0) > 10: start(p)
        except Exception:
            pass


def unpack(f, p):
    d = src(p)
    d.mkdir(parents=True, exist_ok=True)
    tmp = pdir(p) / "up.zip"
    f.save(tmp)
    if tmp.stat().st_size > MAX_ZIP: raise ValueError("Zip exceeds 15 MB")
    with zipfile.ZipFile(tmp) as z:
        infos = [i for i in z.infolist() if not i.filename.startswith("__MACOSX")]
        if sum(i.file_size for i in infos) > 150 * 1024 * 1024: raise ValueError("Unzipped size too large")
        names = [i.filename for i in infos]
        strip = len({n.split("/")[0] for n in names}) == 1 and all("/" in n for n in names)
        for i in infos:
            n = i.filename.split("/", 1)[1] if strip else i.filename
            if not n or n.endswith("/"): continue
            t = (d / n).resolve()
            if d.resolve() not in t.parents: raise ValueError("Unsafe path in zip")
            t.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as s, open(t, "wb") as o: shutil.copyfileobj(s, o)
    tmp.unlink()


def auth(fn):
    def w(*a, **k):
        if not session.get("uid"): return jsonify(error="Login required"), 401
        return fn(*a, **k)
    w.__name__ = fn.__name__
    return w


def owned(p):
    r = row(p)
    if not r or (r["uid"] != session.get("uid") and not session.get("admin")): abort(404)
    return r


def safe(p, rel):
    d = src(p).resolve()
    t = (d / rel.lstrip("/")).resolve()
    if t != d and d not in t.parents: abort(400)
    return t


@app.errorhandler(413)
def big(e): return jsonify(error="File exceeds 15 MB"), 413


@app.route("/")
def index(): return redirect("/dashboard" if session.get("uid") else "/login")


@app.route("/health")
def health(): return "ok"


@app.route("/login", methods=["GET", "POST"])
def login():
    err = None
    if request.method == "POST":
        n = request.form.get("username", "").strip().lower()
        u = None
        try:
            with db() as c: u = c.execute("select * from users where name=?", (n,)).fetchone()
        except Exception:
            err = "Database error. Check DATABASE_URL."
        if u and check_password_hash(u["pw"], request.form.get("password", "")):
            session.clear(); session.permanent = True
            session.update(uid=u["id"], admin=u["admin"])
            return redirect("/dashboard")
        err = err or "Invalid username or password"
    return render_template("login.html", err=err, mode="login", reg=REG, warn=warnings())


@app.route("/register", methods=["GET", "POST"])
def register():
    if not REG: abort(404)
    err = None
    if request.method == "POST":
        n, pw, pw2 = request.form.get("username", "").strip().lower(), request.form.get("password", ""), request.form.get("confirm", "")
        if not re.fullmatch(r"[a-z0-9_]{3,24}", n): err = "Username: 3-24 letters, numbers or underscore"
        elif len(pw) < 6: err = "Password must be at least 6 characters"
        elif pw != pw2: err = "Passwords do not match"
        else:
            try:
                with db() as c:
                    if c.execute("select 1 from users where name=?", (n,)).fetchone(): err = "Username already taken"
                    else:
                        c.execute("insert into users(name,pw) values(?,?)", (n, generate_password_hash(pw)))
                        u = c.execute("select * from users where name=?", (n,)).fetchone()
                if not err:
                    session.clear(); session.permanent = True
                    session.update(uid=u["id"], admin=0)
                    return redirect("/dashboard")
            except Exception:
                err = "Database error. Check DATABASE_URL."
    return render_template("login.html", err=err, mode="register", reg=REG, warn=warnings())


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/dashboard")
def dashboard():
    if not session.get("uid"): return redirect("/login")
    return render_template("dash.html")


@app.route("/project/<p>")
def project(p):
    if not session.get("uid"): return redirect("/login")
    owned(p)
    return render_template("project.html", pid=p)


@app.get("/api/projects")
@auth
def plist():
    with db() as c:
        rs = c.execute("select * from projects" if session.get("admin") else "select * from projects where uid=?", () if session.get("admin") else (session["uid"],)).fetchall()
    return jsonify([dict(id=r["id"], name=r["name"], running=alive(r["id"]), installing=r["id"] in installing) for r in rs])


@app.post("/api/projects")
@auth
def create():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith(".zip"): return jsonify(error="Upload a .zip file"), 400
    p = secrets.token_hex(4)
    try: unpack(f, p)
    except Exception as e:
        shutil.rmtree(pdir(p), ignore_errors=True)
        return jsonify(error=str(e)), 400
    with db() as c: c.execute("insert into projects values(?,?,?,?,1,?)", (p, session["uid"], (request.form.get("name") or "Unnamed").strip()[:40], detect_cmd(p), time.time()))
    threading.Thread(target=deploy, args=(p,), daemon=True).start()
    return jsonify(id=p)


@app.post("/api/p/<p>/<act>")
@auth
def action(p, act):
    owned(p)
    j = request.get_json(silent=True) or {}
    if act == "start": set_want(p, 1); start(p)
    elif act == "stop": set_want(p, 0); stop(p)
    elif act == "restart": stop(p); set_want(p, 1); start(p)
    elif act == "cmd":
        with db() as c: c.execute("update projects set cmd=? where id=?", (str(j.get("cmd", ""))[:300], p))
    elif act == "pkg":
        x = str(j.get("name", "")).strip()
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]=<>~! ,]+", x): return jsonify(error="Invalid package"), 400
        pk = [y for y in pkglist(p) if y] + [x]
        (pdir(p) / "packages.txt").write_text("\n".join(dict.fromkeys(pk)))
        threading.Thread(target=pip_install, args=(p, [x]), daemon=True).start()
    elif act == "unpkg":
        (pdir(p) / "packages.txt").write_text("\n".join(y for y in pkglist(p) if y and y != j.get("name")))
    elif act == "deploy":
        f = request.files.get("file")
        if not f: return jsonify(error="No file"), 400
        stop(p); shutil.rmtree(src(p), ignore_errors=True)
        try: unpack(f, p)
        except Exception as e: return jsonify(error=str(e)), 400
        with db() as c: c.execute("update projects set cmd=? where id=?", (detect_cmd(p), p))
        threading.Thread(target=deploy, args=(p,), daemon=True).start()
    elif act == "delete":
        stop(p); set_want(p, 0)
        with db() as c: c.execute("delete from projects where id=?", (p,))
        shutil.rmtree(pdir(p), ignore_errors=True)
    else: abort(404)
    return jsonify(ok=True)


@app.get("/api/p/<p>/status")
@auth
def status(p):
    r = owned(p)
    lg = ""
    try:
        with open(logf(p), "rb") as f:
            f.seek(0, 2); n = f.tell(); f.seek(max(0, n - 30000)); lg = f.read().decode(errors="replace")
    except FileNotFoundError: pass
    return jsonify(name=r["name"], cmd=r["cmd"], running=alive(p), installing=p in installing, log=lg,
                   hist=list(hist.get(p, [])), packages=[x for x in pkglist(p) if x], port=port_for(p))


@app.route("/api/p/<p>/files")
@auth
def files(p):
    owned(p)
    d = safe(p, request.args.get("path", ""))
    if not d.is_dir(): abort(404)
    es = sorted(d.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
    return jsonify([dict(name=e.name, dir=e.is_dir(), size=e.stat().st_size) for e in es])


@app.route("/api/p/<p>/file", methods=["GET", "PUT", "DELETE"])
@auth
def file(p):
    owned(p)
    if request.method == "PUT":
        j = request.get_json(force=True)
        t = safe(p, j["path"]); t.parent.mkdir(parents=True, exist_ok=True)
        t.write_text(j.get("content", ""))
        return jsonify(ok=True)
    t = safe(p, request.args.get("path", ""))
    if request.method == "DELETE":
        shutil.rmtree(t) if t.is_dir() else t.unlink()
        return jsonify(ok=True)
    if not t.is_file() or t.stat().st_size > 1_000_000: return jsonify(error="Cannot open this file"), 400
    return jsonify(content=t.read_text(errors="replace"))


@app.route("/run/<p>/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
@app.route("/run/<p>/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
def proxy(p, path):
    import urllib.request, urllib.error
    if not row(p) or not alive(p): return "Project is not running", 503
    qs = "?" + request.query_string.decode() if request.query_string else ""
    hd = {k: v for k, v in request.headers if k.lower() not in ("host", "content-length", "connection", "cookie")}
    rq = urllib.request.Request(f"http://127.0.0.1:{port_for(p)}/{path}{qs}", data=request.get_data() or None, method=request.method, headers=hd)
    try: r = urllib.request.urlopen(rq, timeout=60)
    except urllib.error.HTTPError as e: r = e
    except Exception: return "Upstream error", 502
    skip = ("transfer-encoding", "connection", "content-encoding", "set-cookie", "content-length")
    return Response(r.read(), r.status, [(k, v) for k, v in r.getheaders() if k.lower() not in skip])


init()
if not ON_VERCEL:
    threading.Thread(target=watchdog, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)), threaded=True)
