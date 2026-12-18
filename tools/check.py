"""Isolated regression checks for this teaching repository. No external target."""
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from datetime import datetime, timezone
from importlib.metadata import version
from urllib.parse import urlencode
from threading import Thread
from werkzeug.serving import make_server, WSGIRequestHandler
import html, io, json, logging, os, re, secrets, sqlite3, subprocess, sys

out = Path(sys.argv[1] if len(sys.argv)>1 else "reports")
out.mkdir(parents=True, exist_ok=True)
def save(name, rows):
    meta = dict(utc=datetime.now(timezone.utc).isoformat(), python=sys.version.split()[0],
                flask=version("flask"), werkzeug=version("werkzeug"),
                curl=subprocess.check_output(["curl","--version"],text=True).splitlines()[0],
                results=rows, failed=sum(not x["pass"] for x in rows))
    (out/(name+".json")).write_text(json.dumps(meta, ensure_ascii=False, indent=2)+"\n")
    print(name, "checks:",len(rows),"failed:",meta["failed"])
    def td(v):
        return "<td>"+html.escape(str(v))+"</td>"
    page = """<!doctype html><html lang="uk"><meta charset="utf-8"><title>SDLC Demo</title>
    <style>body{font:16px system-ui;max-width:1120px;margin:4rem auto;color:#163048}
    table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:10px;border-bottom:1px solid #cedddd}
    th{background:#183f53;color:white}.ok{color:#006655}.bad{color:#9f3320}</style>"""
    page += f'<h1>{name.upper()} — перевірки стенда</h1><p>{meta["utc"]} • Flask {meta["flask"]} • Не пройдено {meta["failed"]} з {len(rows)}</p>'
    page += '<table><tr><th>ID</th><th>Контроль</th><th>Ризик у разі відмови</th><th>Спостереження</th><th>Статус</th></tr>'
    for x in rows:
        page += "<tr class="+("ok" if x["pass"] else "bad")+">"+"".join(td(x[k]) for k in ["id","test","severity","observed"])+td("PASS" if x["pass"] else "FAIL")+"</tr>"
    (out/(name+".html")).write_text(page+"</table></html>")
    return meta["failed"]

dbrows, web = [], []
def check(rows, key, name, severity, obs, passed):
    rows.append({"id":key,"test":name,"severity":severity,"observed":obs,"pass":bool(passed)})

class Quiet(WSGIRequestHandler):
    def log(self,*args): pass

with TemporaryDirectory() as tmp:
    root=Path(tmp)
    db=root/"demo.sqlite3"
    password=secrets.token_urlsafe(24)
    os.environ.update(DB_PATH=str(db),SECRET_KEY=secrets.token_hex(32),DEMO_PASSWORD=password)
    subprocess.run([sys.executable,"src/db.py"],check=True,stdout=subprocess.DEVNULL)
    with closing(sqlite3.connect(db)) as con:
        cols=[r[1] for r in con.execute("PRAGMA table_info(users)")]
        old="password" in cols
        check(dbrows,"A1","Схема users без відкритого пароля","High",cols,not old and "password_hash" in cols)
        if old:
            password=con.execute("SELECT password FROM users WHERE username='alice'").fetchone()[0]
            valid=0
        else:
            vals=list(con.execute("SELECT salt,password_hash FROM users"))
            valid=sum(len(s)==16 and len(h)==32 for s,h in vals)
        n=con.execute("SELECT count(*) FROM users").fetchone()[0]
        check(dbrows,"A2","Сіль 16 Б і похідний ключ 32 Б","High",f"{valid}/{n}",valid==n and n>0)
        con.execute("INSERT INTO posts(title,body) VALUES (?,?)",("Persistence","fixture"))
        con.commit()
    subprocess.run([sys.executable,"src/db.py"],check=True,stdout=subprocess.DEVNULL)
    with closing(sqlite3.connect(db)) as con:
        count=con.execute("SELECT count(*) FROM posts WHERE title='Persistence'").fetchone()[0]
        check(dbrows,"A3","Повторний запуск зберігає запис","High",count,count==1)
    env=os.environ.copy()
    del env['SECRET_KEY']
    run=subprocess.run([sys.executable,"-c","import app"],cwd="src",env=env,capture_output=True)
    check(dbrows,"A4","Відмова за відсутності SECRET_KEY","High",run.returncode,run.returncode!=0 and b"SECRET_KEY" in run.stderr)
    sys.path.insert(0,str(Path("src").resolve()))
    from app import app
    stream=io.StringIO()
    app.logger.addHandler(logging.StreamHandler(stream))
    app.logger.setLevel(logging.INFO)
    cert,key,jar=(str(root/p) for p in ("test.pem","key.pem","jar"))
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
        "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",cert],
        stderr=subprocess.DEVNULL,check=True)
    srv=make_server("127.0.0.1",0,app,ssl_context=(cert,key),request_handler=Quiet)
    t=Thread(target=srv.serve_forever,daemon=True)
    t.start()
    def http(path,form=None):
        args=["curl","-q","--noproxy","*","-sS","--max-time","5","--cacert",cert,"-b",jar,"-c",jar,
              "-D","-","https://127.0.0.1:"+str(srv.server_port)+path]
        if form is not None: args+=["--data-binary","@-"]
        raw=subprocess.check_output(args,input=urlencode(form).encode() if form is not None else None).decode()
        head,body=raw.split("\r\n\r\n",1)
        headers={k.lower():v.strip() for k,v in [s.split(":",1) for s in head.split("\r\n")[1:]]}
        return int(head.split()[1]),headers,body
    def token(body):
        m=re.search('name="csrf" value="([^"]+)"',body)
        return m[1] if m else ""
    def d(*args): check(web,*args)
    try:
        s,h,b=http("/")
        d("D01","GET /","Low",s,s==200 and "SDLC" in b)
        flags=[k for k,v in [("content-security-policy","frame-ancestors 'none'"),("x-content-type-options","nosniff"),("cache-control","no-store"),("x-frame-options","DENY")] if v in h.get(k,"")]
        d("D02","Заголовки захисту /","Medium",f"{len(flags)}/4",len(flags)==4)
        s,h,b=http("/profile")
        d("D03","Профіль гостя","High",str(s)+" "+h.get("location",""),s==302 and h.get("location")=="/login")
        s,h,b=http("/search?q=Welcome")
        d("D04","Пошук допису Welcome","Low",s,s==200 and "This is a demo post." in b)
        shown="SELECT id" in b
        d("D05","SQL приховано у відповіді","Medium","SQL visible" if shown else "no SQL",s==200 and not shown)
        s,h,b=http("/echo?"+urlencode({"msg":"<b>demo</b>"}))
        safe="&lt;b&gt;demo&lt;/b&gt;" in b or (h.get("content-type","").startswith("text/plain") and "<b>demo</b>" in b)
        d("D06","Екранування тексту /echo","High","text" if safe else "raw markup",s==200 and safe)
        for k,path,size in [("D07","/search?q=",121),("D08","/echo?msg=",257)]:
            s,h,b=http(path+"a"*size)
            d(k,path.split("?")[0]+" — "+str(size)+" символів","Low",s,s==400)
        s,h,b=http("/login")
        csrf=token(b)
        d("D09","CSRF у формі входу","Medium","present" if csrf else "missing",s==200 and len(csrf)>20)
        s,h,b=http("/login",{})
        d("D10","POST без CSRF відхилено","Medium",s,s==400)
        s,h,b=http("/login",{"csrf":csrf,"username":"alice","password":password})
        d("D11","Вхід тестового користувача","High",str(s)+" "+h.get("location",""),s==302 and h.get("location")=="/profile")
        attrs=[k for k in ("Secure","HttpOnly","SameSite=Lax") if k in h.get("set-cookie","")]
        d("D12","Атрибути сесії","Medium",attrs,len(attrs)==3)
        s,h,b=http("/profile")
        d("D13","Профіль власника","High",s,s==200 and "alice" in b)
        s,h,b=http("/logout",{"csrf":token(b)})
        guest=http("/profile")
        d("D14","Вихід та повторний доступ","Medium",f"{s} / {guest[0]}",s==302 and guest[0]==302 and guest[1].get("location")=="/login")
        s,h,b=http("/login",{"x":"a"*8200})
        d("D15","Ліміт тіла 8 КіБ","Low",s,s==413)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()
    log=stream.getvalue()
    events=[x for x in ("auth.success","auth.logout") if x in log]
    check(dbrows,"A5","Аудит входу та виходу без облікових даних","Medium",events,len(events)==2 and password not in log and "alice" not in log and (not csrf or csrf not in log))
    failed=save("data",dbrows)+save("dast",web)
sys.exit(1 if failed else 0)
