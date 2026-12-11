from flask import Flask, request, redirect, url_for, session, render_template_string, send_from_directory, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import sqlite3, os, hashlib, json, time
from datetime import datetime

app=Flask(__name__)
app.secret_key="change-this-secret-key"
BASE=os.path.dirname(os.path.abspath(__file__))
UPLOAD=os.path.join(BASE,"uploads"); DB=os.path.join(BASE,"secure_storage.db")
os.makedirs(UPLOAD,exist_ok=True)
ALLOWED={"pdf","doc","docx","txt","png","jpg","jpeg","gif","xlsx","xls","ppt","pptx","zip"}

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c

def init():
    c=db()
    c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,email TEXT UNIQUE,password TEXT,created TEXT)")
    c.execute("""CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY,user_id INTEGER,filename TEXT,stored TEXT,file_hash TEXT,
        block_hash TEXT,block_index INTEGER,uploaded TEXT,status TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY,user_id INTEGER,action TEXT,filename TEXT,details TEXT,created TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS blockchain(
        id INTEGER PRIMARY KEY,block_index INTEGER,timestamp TEXT,data TEXT,
        previous_hash TEXT,nonce INTEGER,block_hash TEXT)""")
    if c.execute("SELECT COUNT(*) FROM blockchain").fetchone()[0]==0:
        add_block({"type":"GENESIS","message":"Blockchain Secure File Storage"},c)
    c.commit(); c.close()

def block_hash(i,t,data,prev,nonce):
    return hashlib.sha256(f"{i}{t}{json.dumps(data,sort_keys=True)}{prev}{nonce}".encode()).hexdigest()

def add_block(data,c=None):
    own=c is None
    if own: c=db()
    p=c.execute("SELECT * FROM blockchain ORDER BY block_index DESC LIMIT 1").fetchone()
    i=0 if not p else p["block_index"]+1
    prev="0" if not p else p["block_hash"]; t=datetime.now().isoformat(timespec="seconds"); n=0
    while True:
        h=block_hash(i,t,data,prev,n)
        if h.startswith("000"): break
        n+=1
    c.execute("INSERT INTO blockchain(block_index,timestamp,data,previous_hash,nonce,block_hash) VALUES(?,?,?,?,?,?)",
              (i,t,json.dumps(data),prev,n,h))
    if own: c.commit(); c.close()
    return {"index":i,"hash":h}

def chain_valid():
    c=db(); rows=c.execute("SELECT * FROM blockchain ORDER BY block_index").fetchall(); c.close()
    prev="0"
    for r in rows:
        data=json.loads(r["data"])
        h=block_hash(r["block_index"],r["timestamp"],data,r["previous_hash"],r["nonce"])
        if r["previous_hash"]!=prev or h!=r["block_hash"] or not h.startswith("000"): return False
        prev=h
    return True

def filehash(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for x in iter(lambda:f.read(1024*1024),b""): h.update(x)
    return h.hexdigest()

def audit(uid,action,filename="",details=""):
    c=db(); c.execute("INSERT INTO logs(user_id,action,filename,details,created) VALUES(?,?,?,?,?)",
                       (uid,action,filename,details,datetime.now().strftime("%d-%m-%Y %H:%M:%S"))); c.commit(); c.close()

def login_required(f):
    def w(*a,**k):
        if "uid" not in session:return redirect("/login")
        return f(*a,**k)
    w.__name__=f.__name__; return w

CSS="""<style>
*{box-sizing:border-box}body{margin:0;font-family:Arial;background:#f4f7fb;color:#172033}
.nav{height:64px;background:linear-gradient(90deg,#0d2b63,#2563eb);color:white;padding:0 28px;display:flex;align-items:center;justify-content:space-between}
.logo{font-weight:800}.layout{display:flex;min-height:calc(100vh - 64px)}.side{width:220px;background:#101a2b;color:white;padding:22px 12px}
.side h3{font-size:14px;padding:0 12px}.side a{display:block;padding:12px;border-radius:8px;color:#dbe5f5;margin:4px 0}.side a:hover{background:#2563eb;color:white}
.main{flex:1;padding:30px;max-width:1250px}.card,.stat{background:white;border-radius:12px;padding:20px;box-shadow:0 3px 15px #0000000d;margin-bottom:18px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:15px}.stat small{color:#667085}.stat b{font-size:28px;display:block;margin-top:8px}
table{width:100%;border-collapse:collapse}th,td{padding:11px;border-bottom:1px solid #eee;text-align:left;font-size:13px}th{color:#667085}
input{width:100%;padding:11px;margin:6px 0 14px;border:1px solid #d6dbe5;border-radius:7px}.btn{background:#2563eb;color:#fff;border:0;padding:10px 17px;border-radius:7px;font-weight:bold;cursor:pointer;display:inline-block}
.badge{padding:5px 9px;border-radius:20px;font-size:12px}.ok{background:#dff6e8;color:#137333}.bad{background:#ffe2e2;color:#c62828}.msg{padding:12px;border-radius:7px;background:#e5f7eb;color:#166534;margin-bottom:15px}
.hash{font:12px Consolas;background:#f2f4f7;padding:9px;word-break:break-all;border-radius:6px}.auth{min-height:100vh;background:linear-gradient(135deg,#0d2b63,#2563eb);display:flex;align-items:center;justify-content:center}.authbox{width:400px;background:#fff;padding:32px;border-radius:15px}.center{text-align:center}
@media(max-width:800px){.side{display:none}.stats{grid-template-columns:1fr 1fr}.main{padding:15px}}
</style>"""

def page(title,body,active=""):
    user=""
    if "uid" in session:
        c=db(); u=c.execute("SELECT * FROM users WHERE id=?",(session["uid"],)).fetchone(); c.close()
        user=u["username"] if u else ""
    side=f"""<div class="side"><h3>🔐 BLOCKCHAIN<br>FILE STORAGE</h3>
    <a href="/dashboard">⌂ Dashboard</a><a href="/upload">⬆ Upload File</a>
    <a href="/files">▣ My Files</a><a href="/verify">✓ Verify File</a>
    <a href="/logs">◷ Audit Logs</a><a href="/profile">◯ Profile</a><a href="/logout">⇥ Logout</a></div>""" if user else ""
    return f"""<!doctype html><html><head><title>{title}</title>{CSS}</head><body>
    <div class="nav"><div class="logo">🔐 Blockchain File Storage</div><div>{user}</div></div>
    <div class="layout">{side}<main class="main">{body}</main></div></body></html>"""

@app.route("/")
def home(): return redirect("/dashboard" if "uid" in session else "/login")

@app.route("/register",methods=["GET","POST"])
def register():
    if request.method=="POST":
        u=request.form["username"].strip(); e=request.form["email"].strip(); p=request.form["password"]
        if len(p)<6: flash("Password must contain at least 6 characters.")
        else:
            c=db()
            try:
                c.execute("INSERT INTO users(username,email,password,created) VALUES(?,?,?,?)",
                          (u,e,generate_password_hash(p),datetime.now().strftime("%d-%m-%Y %H:%M:%S"))); c.commit()
                c.close(); flash("Registration successful."); return redirect("/login")
            except sqlite3.IntegrityError: c.close(); flash("Username or email already exists.")
    return """<div class="auth"><div class="authbox"><h2 class="center">🔐 Create Account</h2>
    <form method="post"><label>Username</label><input name="username" required>
    <label>Email</label><input type="email" name="email" required><label>Password</label>
    <input type="password" name="password" required><button class="btn" style="width:100%">Register</button></form>
    <p class="center"><a href="/login">Already have an account? Login</a></p></div></div>""".replace("</style>","</style>")+CSS

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        c=db(); u=c.execute("SELECT * FROM users WHERE username=?",(request.form["username"],)).fetchone(); c.close()
        if u and check_password_hash(u["password"],request.form["password"]):
            session["uid"]=u["id"]; audit(u["id"],"Login"); return redirect("/dashboard")
        flash("Invalid username or password.")
    return """<div class="auth"><div class="authbox"><h2 class="center">🔐 Blockchain File Storage</h2>
    <p class="center">Secure. Immutable. Verifiable.</p><form method="post"><label>Username</label>
    <input name="username" required><label>Password</label><input type="password" name="password" required>
    <button class="btn" style="width:100%">Login</button></form><p class="center"><a href="/register">Create account</a></p></div></div>"""+CSS

@app.route("/logout")
def logout():
    if "uid" in session: audit(session["uid"],"Logout")
    session.clear(); return redirect("/login")

@app.route("/dashboard")
@login_required
def dashboard():
    c=db(); uid=session["uid"]
    total=c.execute("SELECT COUNT(*) FROM files WHERE user_id=?",(uid,)).fetchone()[0]
    ok=c.execute("SELECT COUNT(*) FROM files WHERE user_id=? AND status='Verified'",(uid,)).fetchone()[0]
    bad=c.execute("SELECT COUNT(*) FROM files WHERE user_id=? AND status='Tampered'",(uid,)).fetchone()[0]
    blocks=c.execute("SELECT COUNT(*) FROM blockchain").fetchone()[0]
    fs=c.execute("SELECT * FROM files WHERE user_id=? ORDER BY id DESC LIMIT 5",(uid,)).fetchall(); c.close()
    rows="".join(f"<tr><td>{x['filename']}</td><td>{x['file_hash'][:18]}...</td><td><span class='badge {'ok' if x['status']=='Verified' else 'bad'}'>{x['status']}</span></td><td>{x['uploaded']}</td></tr>" for x in fs)
    body=f"""<h1>Dashboard</h1><p>Overview of your secure file storage.</p><div class="stats">
    <div class="stat"><small>Total Files</small><b>{total}</b></div><div class="stat"><small>Verified</small><b>{ok}</b></div>
    <div class="stat"><small>Tampered</small><b>{bad}</b></div><div class="stat"><small>Blockchain Blocks</small><b>{blocks}</b></div></div>
    <div class="card"><h2>Recent Files</h2><table><tr><th>File</th><th>SHA-256</th><th>Status</th><th>Uploaded</th></tr>{rows or '<tr><td colspan=4>No files yet.</td></tr>'}</table></div>
    <div class="card"><b>Blockchain:</b> <span class="badge {'ok' if chain_valid() else 'bad'}">{'Valid' if chain_valid() else 'Invalid'}</span></div>"""
    return page("Dashboard",body)

@app.route("/upload",methods=["GET","POST"])
@login_required
def upload():
    if request.method=="POST":
        f=request.files.get("file")
        if not f or not f.filename: flash("Select a file."); return redirect("/upload")
        if "." not in f.filename or f.filename.rsplit(".",1)[1].lower() not in ALLOWED: flash("File type not allowed."); return redirect("/upload")
        name=secure_filename(f.filename); stored=f"{int(time.time())}_{session['uid']}_{name}"; path=os.path.join(UPLOAD,stored); f.save(path)
        h=filehash(path); b=add_block({"type":"FILE_UPLOAD","filename":name,"file_hash":h,"owner":session["uid"]})
        c=db(); c.execute("""INSERT INTO files(user_id,filename,stored,file_hash,block_hash,block_index,uploaded,status)
                            VALUES(?,?,?,?,?,?,?,?,?)""",(session["uid"],name,stored,h,b["hash"],b["index"],datetime.now().strftime("%d-%m-%Y %H:%M:%S"),"Verified")); c.commit(); c.close()
        audit(session["uid"],"File Upload",name,f"SHA256={h}; Block={b['index']}; Hash={b['hash']}"); flash("File uploaded and recorded on blockchain."); return redirect("/files")
    return page("Upload",f"""<h1>Upload File</h1><div class="card"><form method="post" enctype="multipart/form-data">
    <input type="file" name="file" required><button class="btn">⬆ Upload & Secure</button></form></div>""")

@app.route("/files")
@login_required
def files():
    c=db(); fs=c.execute("SELECT * FROM files WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall(); c.close()
    rows="".join(f"""<tr><td>{x['filename']}</td><td><div class="hash">{x['file_hash']}</div></td><td>#{x['block_index']}</td>
    <td><span class="badge {'ok' if x['status']=='Verified' else 'bad'}">{x['status']}</span></td><td><a class="btn" href="/download/{x['id']}">Download</a></td></tr>""" for x in fs)
    return page("My Files",f"""<h1>My Files</h1><div class="card"><table><tr><th>File</th><th>SHA-256</th><th>Block</th><th>Status</th><th>Action</th></tr>{rows or '<tr><td colspan=5>No files.</td></tr>'}</table></div>""")

@app.route("/download/<int:i>")
@login_required
def download(i):
    c=db(); x=c.execute("SELECT * FROM files WHERE id=? AND user_id=?",(i,session["uid"])).fetchone(); c.close()
    if not x:return "Not found",404
    return send_from_directory(UPLOAD,x["stored"],as_attachment=True,download_name=x["filename"])

@app.route("/verify",methods=["GET","POST"])
@login_required
def verify():
    result=""
    if request.method=="POST":
        f=request.files.get("file")
        if not f or not f.filename: result="<div class='msg'>Select a file.</div>"
        else:
            temp=os.path.join(UPLOAD,"verify_"+str(time.time())+"_"+secure_filename(f.filename)); f.save(temp); h=filehash(temp); os.remove(temp)
            c=db(); x=c.execute("SELECT * FROM files WHERE user_id=? AND file_hash=?",(session["uid"],h)).fetchone(); c.close()
            if x and chain_valid():
                result=f"""<div class="card"><h2 style="color:#198754">✓ File is Authentic</h2><p>No tampering detected.</p>
                <p><b>SHA-256</b></p><div class="hash">{h}</div><p>Blockchain Block: #{x['block_index']}</p><div class="hash">{x['block_hash']}</div></div>"""
                audit(session["uid"],"File Verification",f.filename,"Authentic; hash matched")
            else:
                result=f"""<div class="card"><h2 style="color:#c62828">✕ Possible Tampering</h2><p>No matching blockchain file record was found.</p>
                <div class="hash">{h}</div></div>"""
                audit(session["uid"],"File Verification",f.filename,"Hash mismatch")
    return page("Verify",f"""<h1>Verify File Integrity</h1><div class="card"><form method="post" enctype="multipart/form-data">
    <input type="file" name="file" required><button class="btn">✓ Verify File</button></form></div>{result}""")

@app.route("/logs")
@login_required
def logs():
    c=db(); rs=c.execute("SELECT * FROM logs WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall(); c.close()
    rows="".join(f"<tr><td>{r['action']}</td><td>{r['filename'] or '-'}</td><td>{r['details'] or '-'}</td><td>{r['created']}</td></tr>" for r in rs)
    return page("Audit Logs",f"""<h1>Audit Logs</h1><div class="card"><table><tr><th>Action</th><th>File</th><th>Details</th><th>Date</th></tr>{rows}</table></div>""")

@app.route("/profile")
@login_required
def profile():
    c=db(); u=c.execute("SELECT * FROM users WHERE id=?",(session["uid"],)).fetchone(); c.close()
    return page("Profile",f"""<h1>Profile</h1><div class="card"><h2>👤 {u['username']}</h2><p><b>Email:</b> {u['email']}</p>
    <p><b>Member Since:</b> {u['created']}</p><a class="btn" href="/logout">Logout</a></div>""")

if __name__=="__main__":
    init()
    print("Blockchain Secure File Storage")
    print("Open http://127.0.0.1:5000")
    app.run(debug=True)
