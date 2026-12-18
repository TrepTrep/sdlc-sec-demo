from contextlib import closing
from datetime import timedelta
import logging
import os
import secrets
import sqlite3
import time

from flask import Flask, abort, redirect, render_template, request, session
from db import DB_PATH, derive

app = Flask(__name__)
key = os.environ.get("SECRET_KEY","")
if len(key) < 32:
    raise RuntimeError("SECRET_KEY must contain at least 32 characters")
app.config.update(SECRET_KEY=key, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=8192,
                  PERMANENT_SESSION_LIFETIME=timedelta(minutes=15))
app.logger.setLevel(logging.INFO)
failures = {}
dummy_salt = secrets.token_bytes(16)

def event(name):
    app.logger.info("auth.%s ts=%d",name,int(time.time()))

def csrf():
    return session.setdefault("csrf", secrets.token_urlsafe(32))

def verify():
    current = session.get("csrf")
    supplied = request.form.get("csrf","")
    if not current or not supplied.isascii() or not secrets.compare_digest(current, supplied):
        abort(400)

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return closing(conn)

@app.after_request
def protect(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/")
def index():
    return render_template("index.html")

@app.get("/echo")
def echo():
    msg = request.args.get("msg","")
    if len(msg)>256:
        abort(400)
    return render_template("echo.html",msg=msg)

@app.get("/search")
def search():
    q = request.args.get("q","")
    if len(q)>120:
        abort(400)
    with get_db() as db:
        rows = db.execute("SELECT id,title,body FROM posts WHERE instr(lower(title),lower(?))>0 "
                          "OR instr(lower(body),lower(?))>0 LIMIT 25", (q,q)).fetchall()
    return render_template("search.html", q=q, rows=rows)

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="GET":
        return render_template("login.html",csrf=csrf())
    verify()
    addr=request.remote_addr
    now=time.monotonic()
    recent=[t for t in failures.get(addr,[]) if t>now-60]
    if len(recent)>=5:
        event("limited")
        return "Try later",429,{"Retry-After":"60"}
    username=request.form.get("username","")
    password=request.form.get("password","")
    with get_db() as db:
        row=db.execute("SELECT id,salt,password_hash FROM users WHERE username=?",(username,)).fetchone()
    value=derive(password,row["salt"] if row else dummy_salt)
    if row and secrets.compare_digest(value,row["password_hash"]):
        failures.pop(addr,None)
        session.clear()
        session.permanent=True
        session["user_id"]=row["id"]
        event("success")
        return redirect("/profile")
    failures[addr]=recent+[now]
    event("failed")
    return render_template("login.html",error="Invalid credentials",csrf=csrf()),401

@app.get("/profile")
def profile():
    uid=session.get("user_id")
    if uid is None:
        return redirect("/login")
    with get_db() as db:
        user=db.execute("SELECT id,username FROM users WHERE id=?",(uid,)).fetchone()
    if not user:
        session.clear()
        return redirect("/login")
    return render_template("profile.html", user=user,csrf=csrf())

@app.post("/logout")
def logout():
    verify()
    session.clear()
    event("logout")
    return redirect("/login")

if __name__ == "__main__":
    app.run(host="127.0.0.1",port=5000,debug=False,threaded=False,
            ssl_context=(os.environ["TLS_CERT"],os.environ["TLS_KEY"]))
