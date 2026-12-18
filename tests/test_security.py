import os, secrets, sqlite3, sys, unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0,str(Path("src").resolve()))
os.environ["SECRET_KEY"]=secrets.token_hex(32)
import app, db

class Controls(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        app.DB_PATH=db.DB_PATH=temp.name+"/private.sqlite3"
        os.environ["DEMO_PASSWORD"]=secrets.token_urlsafe(24)
        db.initialize()
        app.failures.clear()
        self.client=app.app.test_client()
        self.base="https://localhost"
        self.client.get("/login",base_url=self.base)
        with self.client.session_transaction(base_url=self.base) as state:
            self.csrf=state["csrf"]

    def test_limit_and_expiry(self):
        # One synthetic validation failure repeated with a simulated clock.
        def submit():
            return self.client.post("/login",data={"csrf":self.csrf},base_url=self.base).status_code
        with self.assertLogs(app.app.logger,level="INFO") as audit, patch.object(app,"derive",return_value=b""):
            with patch("app.time.monotonic",return_value=1):
                self.assertEqual([submit() for _ in range(6)],[401]*5+[429])
            with patch("app.time.monotonic",return_value=62):
                self.assertEqual(submit(),401)
        log=" ".join(audit.output)
        self.assertIn("auth.limited",log)
        self.assertIn("auth.failed",log)
        self.assertNotIn(self.csrf,log)

    def test_different_salts(self):
        def read():
            with closing(sqlite3.connect(db.DB_PATH)) as con:
                return con.execute("SELECT salt,password_hash FROM users").fetchone()
        a=read()
        db.DB_PATH+=".other"
        db.initialize()
        b=read()
        self.assertNotEqual(a[0],b[0])
        self.assertNotEqual(a[1],b[1])
        self.assertEqual(a[1],db.derive(os.environ["DEMO_PASSWORD"],a[0]))

    def test_preserve_legacy_db(self):
        db.DB_PATH+=".old"
        with closing(sqlite3.connect(db.DB_PATH)) as con:
            con.execute("CREATE TABLE users(password TEXT)")
            con.commit()
        data=Path(db.DB_PATH).read_bytes()
        with self.assertRaisesRegex(RuntimeError,"Legacy schema"):
            db.initialize()
        self.assertEqual(data,Path(db.DB_PATH).read_bytes())

    def test_search_literal_and_bound(self):
        with closing(sqlite3.connect(db.DB_PATH)) as con:
            con.executemany("INSERT INTO posts(title,body) VALUES (?,?)",[("Reader's note","Book")]*30)
            con.commit()
        def query(q):
            return self.client.get("/search",query_string={"q":q},base_url=self.base).text.count("<li>")
        self.assertEqual(query("Reader's"),25)
        self.assertEqual(query("%"),0)
        self.assertEqual(query("a"*120),0)

    def test_own_profile_only(self):
        self.client.post("/login",base_url=self.base,data={"csrf":self.csrf,"username":"alice",
                                                           "password":os.environ["DEMO_PASSWORD"]})
        r=self.client.get("/profile?id=2",base_url=self.base)
        self.assertIn("User: alice",r.text)
        self.assertEqual(self.client.post("/logout",base_url=self.base,data={"csrf":self.csrf}).status_code,400)
        with closing(sqlite3.connect(db.DB_PATH)) as con:
            con.execute("DELETE FROM users")
            con.commit()
        self.assertEqual(self.client.get("/profile",base_url=self.base).location,"/login")

    def test_echo_boundary(self):
        r=self.client.get("/echo",base_url=self.base,query_string={"msg":"а"*256})
        self.assertEqual(r.status_code,200)
        self.assertIn("а"*256,r.text)
