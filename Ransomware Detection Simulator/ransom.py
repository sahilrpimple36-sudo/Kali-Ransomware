from flask import Flask, render_template, request, redirect, session, flash, jsonify
from flask_socketio import SocketIO, emit, join_room
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import mysql.connector
import os, threading, math

app = Flask(__name__)
app.secret_key = "ransom_secret_key"
app.config["SESSION_PERMANENT"] = True
socketio = SocketIO(app, cors_allowed_origins="*")

# In-memory — survives page refresh (server stays running)
active_observers = {}   # username -> Observer
session_counts   = {}   # username -> {infected, suspicious, clean, total, path, scan_id}

# ───────────────────────────────────────────────────────────
#  DATABASE
# ───────────────────────────────────────────────────────────
def get_db():
    return mysql.connector.connect(
        host="localhost", user="root", password="", database="ransomware_db"
    )

# ───────────────────────────────────────────────────────────
#  DETECTION  (3 methods — NO ransom note detection)
# ───────────────────────────────────────────────────────────
RANSOM_EXT = [
    ".encrypted",".enc",".crypto",".locked",".crypt",".crypz",
    ".locky",".zepto",".wncry",".wcry",".petya",".cerber",
    ".vault",".btc",".globe",".darkness",".nochance",
    ".cerber2",".cerber3",".cryptowall",".vvv",".ecc",
    ".ezz",".exx",".zzz",".aaa",".abc",".ccc",
    ".xxx",".ttt",".pays",".onion",".wallet",
    ".wncryt",".wncrypt",".kraken",".impossible",
    ".coverton",".surprise",".kryptonite",".fun",
    ".decrypt2017",".maktub",".fantom",".ctbl",".ctb2",
    ".vaultz",".breaking_bad",".fearware"
]

NORMAL_EXT = [
    ".pdf",".doc",".docx",".xls",".xlsx",".jpg",".jpeg",
    ".png",".txt",".mp4",".mp3",".zip",".rar",".pptx",".csv"
]

def file_entropy(path):
    try:
        with open(path, "rb") as f:
            data = f.read(65536)
        if not data: return 0.0
        freq = [0]*256
        for b in data: freq[b] += 1
        ent = 0.0
        n = len(data)
        for c in freq:
            if c:
                p = c/n
                ent -= p*math.log2(p)
        return round(ent, 2)
    except Exception:
        return 0.0

def detect(filepath):
    fn   = os.path.basename(filepath).lower()
    base = os.path.splitext(fn)[0]

    # 1. Ransomware extension check
    for ext in RANSOM_EXT:
        if fn.endswith(ext):
            return {"status":"encrypted","label":"ENCRYPTED","reason":f"Ransomware extension: {ext}"}

    # 2. Double extension rename attack (.docx.locked, .pdf.encrypted etc.)
    parts = fn.split(".")
    if len(parts) > 2:
        last = "."+parts[-1]; prev = "."+parts[-2]
        if prev in NORMAL_EXT and last in RANSOM_EXT:
            return {"status":"renamed","label":"RENAMED","reason":f"Double-ext rename attack: {prev}{last}"}

    # 3. High entropy = encrypted payload
    if os.path.isfile(filepath):
        ent = file_entropy(filepath)
        if ent > 7.5:
            return {"status":"encrypted","label":"HIGH ENTROPY",
                    "reason":f"Entropy {ent}/8.0 — likely encrypted payload"}

    return {"status":"clean","label":"CLEAN","reason":"No threats detected"}

# ───────────────────────────────────────────────────────────
#  DB HELPERS
# ───────────────────────────────────────────────────────────
def alert_exists(username, filepath, scan_id):
    """Check if alert already exists for THIS scan session."""
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("SELECT id FROM alerts WHERE username=%s AND filepath=%s AND scan_id=%s LIMIT 1",
                    (username, filepath, scan_id))
        ex = cur.fetchone() is not None
        cur.close(); db.close(); return ex
    except Exception: return False

def save_alert(username, filename, filepath, status, label, reason, etype, wpath, scan_id):
    if alert_exists(username, filepath, scan_id): return False
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""INSERT INTO alerts
            (username,filename,filepath,status,label,reason,event_type,watch_path,scan_id)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (username, filename, filepath, status, label, reason, etype, wpath, scan_id))
        db.commit(); cur.close(); db.close(); return True
    except Exception as e:
        print(f"[DB] save_alert: {e}"); return False

def upsert_live_scan_log(username, wpath, total, infected, suspicious, clean, scan_id):
    level = "HIGH" if infected > 0 else ("MEDIUM" if suspicious > 0 else "LOW")
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""UPDATE scan_logs
            SET total_files=%s, infected=%s, suspicious=%s, clean=%s, threat_level=%s,
                scanned_at=NOW(), is_live=1
            WHERE username=%s AND scan_id=%s""",
            (total, infected, suspicious, clean, level, username, scan_id))
        if cur.rowcount == 0:
            cur.execute("""INSERT INTO scan_logs
                (username, watch_path, total_files, infected, suspicious, clean, threat_level, is_live, scan_id)
                VALUES (%s,%s,%s,%s,%s,%s,%s,1,%s)""",
                (username, wpath, total, infected, suspicious, clean, level, scan_id))
        db.commit(); cur.close(); db.close()
    except Exception as e:
        print(f"[DB] upsert_live: {e}")

def finalize_scan_log(username, wpath, total, infected, suspicious, clean, scan_id):
    level = "HIGH" if infected > 0 else ("MEDIUM" if suspicious > 0 else "LOW")
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""UPDATE scan_logs
            SET total_files=%s, infected=%s, suspicious=%s, clean=%s,
                threat_level=%s, is_live=0, scanned_at=NOW()
            WHERE username=%s AND scan_id=%s""",
            (total, infected, suspicious, clean, level, username, scan_id))
        if cur.rowcount == 0:
            cur.execute("""INSERT INTO scan_logs
                (username, watch_path, total_files, infected, suspicious, clean, threat_level, is_live, scan_id)
                VALUES (%s,%s,%s,%s,%s,%s,%s,0,%s)""",
                (username, wpath, total, infected, suspicious, clean, level, scan_id))
        db.commit(); cur.close(); db.close()
    except Exception as e:
        print(f"[DB] finalize_scan: {e}")

def count_unread(username):
    """Count unread alerts for current scan session only."""
    sc = session_counts.get(username, {})
    scan_id = sc.get("scan_id")
    if not scan_id:
        return 0
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("SELECT COUNT(*) FROM alerts WHERE username=%s AND is_read=0 AND scan_id=%s",
                    (username, scan_id))
        n = cur.fetchone()[0]; cur.close(); db.close(); return n
    except Exception: return 0

def get_live(username):
    return session_counts.get(username,
        {"infected":0,"suspicious":0,"clean":0,"total":0,"path":"","scan_id":None})

def is_watching(username):
    o = active_observers.get(username)
    return o is not None and o.is_alive()

def generate_scan_id(username, wpath):
    """Generate unique scan ID."""
    import hashlib, time
    raw = f"{username}_{wpath}_{time.time()}"
    return hashlib.md5(raw.encode()).hexdigest()[:16]

# ───────────────────────────────────────────────────────────
#  INITIAL SCAN
# ───────────────────────────────────────────────────────────
def initial_scan(username, wpath, scan_id):
    total_files = sum(len(f) for _,_,f in os.walk(wpath))
    socketio.emit("scan_progress",
        {"phase":"counting","total":total_files,"scanned":0,"infected":0,"clean":0},
        room=username)
    scanned = 0
    for root, _, files in os.walk(wpath):
        for fname in files:
            fp = os.path.join(root, fname)
            try:
                res = detect(fp)
                sc  = session_counts.setdefault(username,
                    {"infected":0,"suspicious":0,"clean":0,"total":0,"path":wpath,"scan_id":scan_id})
                sc["total"] += 1; scanned += 1
                is_t = res["status"] in ("encrypted","renamed")
                if is_t:
                    sc["infected"] += 1
                    saved = save_alert(username, fname, fp,
                        res["status"],res["label"],res["reason"],"INITIAL_SCAN",wpath,scan_id)
                    if saved:
                        socketio.emit("alert_count",
                            {"count":count_unread(username)}, room=username)
                        socketio.emit("scan_result",{
                            "event":"INITIAL_SCAN","filepath":fp,"filename":fname,
                            "status":res["status"],"label":res["label"],
                            "reason":res["reason"],"is_new":True
                        }, room=username)
                else:
                    sc["clean"] += 1

                if scanned % 15 == 0 or is_t:
                    socketio.emit("scan_progress",{
                        "phase":"scanning","total":total_files,"scanned":scanned,
                        "infected":sc["infected"],"clean":sc["clean"]
                    }, room=username)
                    upsert_live_scan_log(username, wpath, scanned,
                        sc["infected"], sc.get("suspicious",0), sc["clean"], scan_id)

            except Exception as e: print(f"[scan] {fp}: {e}")

    sc = session_counts.get(username, {"infected":0,"clean":0,"total":0,"suspicious":0,"scan_id":scan_id})
    socketio.emit("scan_progress",{
        "phase":"done","total":total_files,"scanned":scanned,
        "infected":sc.get("infected",0),"clean":sc.get("clean",0)}, room=username)
    socketio.emit("initial_scan_done",{
        "total":scanned,"infected":sc.get("infected",0),
        "clean":sc.get("clean",0),"watch_path":wpath}, room=username)
    upsert_live_scan_log(username, wpath, scanned,
        sc.get("infected",0), sc.get("suspicious",0), sc.get("clean",0), scan_id)

# ───────────────────────────────────────────────────────────
#  WATCHDOG
# ───────────────────────────────────────────────────────────
class RansomHandler(FileSystemEventHandler):
    def __init__(self, username, wpath, scan_id):
        self.user=username; self.wpath=wpath; self.scan_id=scan_id

    def _proc(self, etype, fp):
        if os.path.isdir(fp): return
        res  = detect(fp)
        fname= os.path.basename(fp)
        sc   = session_counts.setdefault(self.user,
            {"infected":0,"suspicious":0,"clean":0,"total":0,"path":self.wpath,"scan_id":self.scan_id})
        sc["total"] += 1
        is_t = res["status"] in ("encrypted","renamed")
        if is_t:
            sc["infected"] += 1
            saved = save_alert(self.user, fname, fp,
                res["status"],res["label"],res["reason"],etype,self.wpath,self.scan_id)
            if saved:
                socketio.emit("alert_count",
                    {"count":count_unread(self.user)}, room=self.user)
                socketio.emit("scan_result",{
                    "event":etype,"filepath":fp,"filename":fname,
                    "status":res["status"],"label":res["label"],
                    "reason":res["reason"],"is_new":True
                }, room=self.user)
        else:
            sc["clean"] += 1

        upsert_live_scan_log(self.user, self.wpath, sc["total"],
            sc["infected"], sc.get("suspicious",0), sc["clean"], self.scan_id)

    def on_created(self,e):
        if not e.is_directory: self._proc("CREATED",e.src_path)
    def on_modified(self,e):
        if not e.is_directory: self._proc("MODIFIED",e.src_path)
    def on_moved(self,e):
        if not e.is_directory: self._proc("RENAMED",e.dest_path)
    def on_deleted(self,e):
        if not e.is_directory:
            socketio.emit("file_deleted",
                {"filepath":e.src_path,"filename":os.path.basename(e.src_path)},
                room=self.user)

# ───────────────────────────────────────────────────────────
#  SOCKETIO EVENTS
# ───────────────────────────────────────────────────────────
@socketio.on("join")
def on_join(data):
    username = data.get("username")
    if not username: return
    join_room(username)
    emit("joined",{"msg":f"Joined {username}"})
    emit("alert_count",{"count":count_unread(username)})
    sc = get_live(username)
    emit("live_stats",{
        "watching":is_watching(username),
        "path":sc.get("path",""),
        "total":sc.get("total",0),
        "infected":sc.get("infected",0),
        "clean":sc.get("clean",0),
    })

@socketio.on("start_watch")
def start_watch(data):
    username = session.get("user")
    wpath    = data.get("path","").strip()
    if not username:
        emit("watch_error",{"message":"Session expired."}); return
    if not wpath:
        emit("watch_error",{"message":"Please enter a folder path."}); return
    if not os.path.isdir(wpath):
        emit("watch_error",{"message":f"Folder not found: {wpath}"}); return

    # Stop existing observer if any
    if username in active_observers:
        try:
            sc = session_counts.get(username,{})
            if sc.get("total",0) > 0:
                finalize_scan_log(username, sc.get("path",""), sc.get("total",0),
                    sc.get("infected",0), sc.get("suspicious",0), sc.get("clean",0),
                    sc.get("scan_id",""))
            active_observers[username].stop(); active_observers[username].join()
        except Exception: pass

    # Generate new scan_id for this scan session
    scan_id = generate_scan_id(username, wpath)
    session_counts[username] = {"infected":0,"suspicious":0,"clean":0,"total":0,"path":wpath,"scan_id":scan_id}

    h = RansomHandler(username, wpath, scan_id)
    o = Observer(); o.schedule(h, wpath, recursive=True); o.start()
    active_observers[username] = o
    emit("watch_started",{"message":f"Watching: {wpath}","path":wpath,"scan_id":scan_id})
    threading.Thread(target=initial_scan, args=(username,wpath,scan_id), daemon=True).start()

@socketio.on("stop_watch")
def stop_watch():
    username = session.get("user")
    if username and username in active_observers:
        try:
            sc = session_counts.get(username,{})
            finalize_scan_log(username, sc.get("path",""), sc.get("total",0),
                sc.get("infected",0), sc.get("suspicious",0), sc.get("clean",0),
                sc.get("scan_id",""))
            active_observers[username].stop(); active_observers[username].join()
        except Exception: pass
        del active_observers[username]
        emit("watch_stopped",{"message":"Watchdog stopped."})

# ───────────────────────────────────────────────────────────
#  FLASK ROUTES
# ───────────────────────────────────────────────────────────
@app.route("/")
def login():
    if "user" in session: return redirect("/dashboard")
    return render_template("login.html")

@app.route("/signup")
def signup():
    return render_template("signup.html")

@app.route("/create_account", methods=["POST"])
def create_account():
    u=request.form["username"]; p=request.form["password"]
    db=get_db(); cur=db.cursor()
    try:
        cur.execute("INSERT INTO users (username,password) VALUES (%s,%s)",(u,p))
        db.commit()
    except Exception:
        cur.close(); db.close(); return "Username already exists!"
    cur.close(); db.close(); return redirect("/")

@app.route("/login_check", methods=["POST"])
def login_check():
    u=request.form["username"]; p=request.form["password"]
    db=get_db(); cur=db.cursor(dictionary=True)
    cur.execute("SELECT * FROM users WHERE username=%s AND password=%s",(u,p))
    user=cur.fetchone(); cur.close(); db.close()
    if user:
        session.permanent=True; session["user"]=u
        return redirect("/dashboard")
    flash("Invalid username or password.","error")
    return redirect("/")

@app.route("/dashboard")
def dashboard():
    if "user" not in session: return redirect("/")
    u=session["user"]
    sc = get_live(u)
    return render_template("dashboard.html",
        user=u, unread_alerts=count_unread(u),
        live_stats=sc, is_watching=is_watching(u))

@app.route("/profile")
def profile():
    if "user" not in session: return redirect("/")
    u=session["user"]
    db=get_db(); cur=db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM user_profile WHERE username=%s LIMIT 1",(u,))
        prof=cur.fetchone()
    except Exception: prof=None
    cur.close(); db.close()
    return render_template("profile.html", user=u, profile=prof,
        unread_alerts=count_unread(u), is_watching=is_watching(u))

@app.route("/save_profile", methods=["POST"])
def save_profile():
    if "user" not in session: return redirect("/")
    u=session["user"]
    db=get_db(); cur=db.cursor()
    files_val=", ".join(request.form.getlist("files"))
    try:
        # Check if profile already exists
        cur.execute("SELECT id FROM user_profile WHERE username=%s LIMIT 1",(u,))
        existing = cur.fetchone()
        if existing:
            cur.execute("""UPDATE user_profile SET
                full_name=%s, roll_no=%s, email=%s, phone=%s, branch=%s, semester=%s,
                device_type=%s, os_type=%s, affected=%s, antivirus=%s, file_types=%s,
                password=%s, notes=%s
                WHERE username=%s""",
                (request.form.get("full_name",""),request.form.get("roll_no",""),
                 request.form.get("email",""),request.form.get("phone",""),
                 request.form.get("branch",""),request.form.get("semester",""),
                 request.form.get("device_type",""),request.form.get("os",""),
                 request.form.get("affected",""),request.form.get("antivirus",""),
                 files_val, request.form.get("password",""),
                 request.form.get("notes",""), u))
        else:
            cur.execute("""INSERT INTO user_profile
                (full_name,roll_no,email,phone,branch,semester,device_type,os_type,
                 affected,antivirus,file_types,username,password,notes)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (request.form.get("full_name",""),request.form.get("roll_no",""),
                 request.form.get("email",""),request.form.get("phone",""),
                 request.form.get("branch",""),request.form.get("semester",""),
                 request.form.get("device_type",""),request.form.get("os",""),
                 request.form.get("affected",""),request.form.get("antivirus",""),
                 files_val, u, request.form.get("password",""),
                 request.form.get("notes","")))
        db.commit()
        flash("Profile saved successfully!","success")
    except Exception as e:
        flash(f"Error: {e}","error")
    finally:
        cur.close(); db.close()
    return redirect("/profile")

@app.route("/logs")
def logs():
    if "user" not in session: return redirect("/")
    u = session["user"]
    sc = get_live(u)
    scan_id = sc.get("scan_id")

    db = get_db(); cur = db.cursor(dictionary=True)

    if scan_id:
        # Show only current scan session
        cur.execute("""SELECT *, IF(is_live=1,'LIVE','') as live_flag
            FROM scan_logs WHERE username=%s AND scan_id=%s ORDER BY scanned_at DESC""", (u, scan_id))
        scan_logs = cur.fetchall()
        cur.execute("""SELECT
            SUM(total_files) AS grand_total,
            SUM(infected) AS grand_infected,
            SUM(suspicious) AS grand_suspicious,
            SUM(clean) AS grand_clean,
            COUNT(*) AS total_sessions
            FROM scan_logs WHERE username=%s AND scan_id=%s""", (u, scan_id))
    else:
        cur.execute("""SELECT *, IF(is_live=1,'LIVE','') as live_flag
            FROM scan_logs WHERE username=%s ORDER BY scanned_at DESC LIMIT 1""", (u,))
        scan_logs = cur.fetchall()
        cur.execute("""SELECT
            SUM(total_files) AS grand_total,
            SUM(infected) AS grand_infected,
            SUM(suspicious) AS grand_suspicious,
            SUM(clean) AS grand_clean,
            COUNT(*) AS total_sessions
            FROM scan_logs WHERE username=%s ORDER BY scanned_at DESC LIMIT 1""", (u,))

    totals = cur.fetchone()
    cur.close(); db.close()

    return render_template("logs.html", user=u,
        scan_logs=scan_logs, totals=totals,
        unread_alerts=count_unread(u),
        live_stats=sc,
        is_watching=is_watching(u))

@app.route("/alerts")
def alerts():
    if "user" not in session: return redirect("/")
    u = session["user"]
    sc = get_live(u)
    scan_id = sc.get("scan_id")

    db = get_db(); cur = db.cursor(dictionary=True)

    if scan_id:
        # Show only current scan session alerts
        cur.execute("SELECT * FROM alerts WHERE username=%s AND scan_id=%s ORDER BY detected_at DESC", (u, scan_id))
        all_alerts = cur.fetchall()
        cur.execute("UPDATE alerts SET is_read=1 WHERE username=%s AND scan_id=%s AND is_read=0", (u, scan_id))
        db.commit()
        cur.execute("""SELECT status, COUNT(*) cnt
            FROM alerts WHERE username=%s AND scan_id=%s GROUP BY status""", (u, scan_id))
    else:
        cur.execute("SELECT * FROM alerts WHERE username=%s ORDER BY detected_at DESC LIMIT 50", (u,))
        all_alerts = cur.fetchall()
        cur.execute("UPDATE alerts SET is_read=1 WHERE username=%s AND is_read=0", (u,))
        db.commit()
        cur.execute("""SELECT status, COUNT(*) cnt
            FROM alerts WHERE username=%s GROUP BY status""", (u,))

    by_status = {r["status"]: r["cnt"] for r in cur.fetchall()}
    total_alerts = sum(by_status.values())

    cur.close(); db.close()
    return render_template("alerts.html", user=u,
        alerts=all_alerts,
        by_status=by_status,
        total_alerts=total_alerts,
        unread_alerts=0,
        live_stats=sc,
        is_watching=is_watching(u))

@app.route("/alerts/clear", methods=["POST"])
def clear_alerts():
    if "user" not in session: return redirect("/")
    u = session["user"]
    sc = get_live(u)
    scan_id = sc.get("scan_id")
    db=get_db(); cur=db.cursor()
    if scan_id:
        cur.execute("DELETE FROM alerts WHERE username=%s AND scan_id=%s",(u, scan_id))
    else:
        cur.execute("DELETE FROM alerts WHERE username=%s",(u,))
    db.commit(); cur.close(); db.close()
    flash("All alerts cleared.","success"); return redirect("/alerts")

@app.route("/alerts/delete/<int:aid>", methods=["POST"])
def delete_alert(aid):
    if "user" not in session: return redirect("/")
    db=get_db(); cur=db.cursor()
    cur.execute("DELETE FROM alerts WHERE id=%s AND username=%s",(aid,session["user"]))
    db.commit(); cur.close(); db.close(); return redirect("/alerts")

@app.route("/api/alert_count")
def api_alert_count():
    if "user" not in session: return jsonify({"count":0})
    return jsonify({"count":count_unread(session["user"])})

@app.route("/api/live_stats")
def api_live_stats():
    if "user" not in session: return jsonify({})
    u=session["user"]; sc=get_live(u)
    return jsonify({"watching":is_watching(u),"path":sc.get("path",""),
        "total":sc.get("total",0),"infected":sc.get("infected",0),
        "clean":sc.get("clean",0),"unread":count_unread(u)})

@app.route("/solution")
def solution():
    if "user" not in session: return redirect("/")
    u=session["user"]
    sc = get_live(u)
    scan_id = sc.get("scan_id")

    db=get_db(); cur=db.cursor(dictionary=True)
    if scan_id:
        cur.execute("SELECT * FROM scan_logs WHERE username=%s AND scan_id=%s LIMIT 1", (u, scan_id))
        last_scan = cur.fetchone()
        cur.execute("SELECT status, COUNT(*) cnt FROM alerts WHERE username=%s AND scan_id=%s GROUP BY status", (u, scan_id))
        by_status = {r["status"]: r["cnt"] for r in cur.fetchall()}
        cur.execute("SELECT * FROM alerts WHERE username=%s AND scan_id=%s ORDER BY detected_at DESC LIMIT 30", (u, scan_id))
    else:
        cur.execute("SELECT * FROM scan_logs WHERE username=%s ORDER BY scanned_at DESC LIMIT 1", (u,))
        last_scan = cur.fetchone()
        cur.execute("SELECT status, COUNT(*) cnt FROM alerts WHERE username=%s GROUP BY status", (u,))
        by_status = {r["status"]: r["cnt"] for r in cur.fetchall()}
        cur.execute("SELECT * FROM alerts WHERE username=%s ORDER BY detected_at DESC LIMIT 30", (u,))

    recent_alerts = cur.fetchall()
    cur.close(); db.close()
    return render_template("solution.html", user=u,
        last_scan=last_scan, by_status=by_status, recent_alerts=recent_alerts,
        threat_level=last_scan["threat_level"] if last_scan else "LOW",
        total_threats=sum(by_status.values()),
        live_stats=sc, is_watching=is_watching(u),
        unread_alerts=count_unread(u))

@app.route("/settings")
def settings():
    if "user" not in session: return redirect("/")
    return render_template("settings.html", user=session["user"],
        unread_alerts=count_unread(session["user"]),
        is_watching=is_watching(session["user"]))

@app.route("/about")
def about():
    if "user" not in session: return redirect("/")
    return render_template("about.html", user=session["user"])

@app.route("/contact")
def contact():
    if "user" not in session: return redirect("/")
    return render_template("contact.html", user=session["user"])

@app.route("/contact_submit", methods=["POST"])
def contact_submit():
    if "user" not in session: return redirect("/")
    db=get_db(); cur=db.cursor()
    try:
        cur.execute("INSERT INTO contact_messages (name,email,subject,message) VALUES (%s,%s,%s,%s)",
            (request.form["contact_name"],request.form["contact_email"],
             request.form.get("contact_subject",""),request.form["contact_message"]))
        db.commit()
    finally:
        cur.close(); db.close()
    flash("Message sent!","success"); return redirect("/contact")

@app.route("/delete_account")
def delete_account():
    if "user" not in session: return redirect("/")
    u=session["user"]
    db=get_db(); cur=db.cursor()
    try:
        for t in ["users","user_profile","alerts","scan_logs"]:
            cur.execute(f"DELETE FROM {t} WHERE username=%s",(u,))
        db.commit()
    finally:
        cur.close(); db.close()
    session.clear(); return redirect("/")

@app.route("/logout")
def logout():
    u=session.get("user")
    if u and u in active_observers:
        try:
            sc=session_counts.get(u,{})
            if sc.get("total",0) > 0:
                finalize_scan_log(u, sc.get("path",""), sc.get("total",0),
                    sc.get("infected",0), sc.get("suspicious",0), sc.get("clean",0),
                    sc.get("scan_id",""))
            active_observers[u].stop(); active_observers[u].join()
        except Exception: pass
        del active_observers[u]
    if u in session_counts: del session_counts[u]
    session.clear(); return redirect("/")

if __name__ == "__main__":
    socketio.run(app, debug=True, port=5002)