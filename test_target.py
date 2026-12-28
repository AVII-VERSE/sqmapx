import sqlite3, time, subprocess, urllib.request, os
from flask import Flask, request

app = Flask(__name__)
DB = "test_vuln.db"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def connect_db():
    conn = sqlite3.connect(DB)
    conn.create_function("SLEEP", 1, lambda s: (time.sleep(s), 0)[1])
    return conn

def init_db():
    conn = connect_db()
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS artists")
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("CREATE TABLE artists (id INTEGER PRIMARY KEY, name TEXT, country TEXT)")
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    c.executemany("INSERT INTO artists (name, country) VALUES (?, ?)",
                  [("Picasso", "Spain"), ("Van Gogh", "Netherlands"), ("Monet", "France")])
    c.executemany("INSERT INTO users (username, password) VALUES (?, ?)",
                  [("admin", "s3cr3t"), ("bob", "hunter2")])
    conn.commit()
    conn.close()

@app.route("/")
def index():
    return ('<html><body>'
            '<a href="/artists.php?artist=1">artists</a> '
            '<a href="/blind.php?artist=1">blind</a> '
            '<a href="/xss.php?q=test">xss</a> '
            '<a href="/cmd.php?host=test">cmd</a> '
            '<a href="/ssrf.php?url=test">ssrf</a> '
            '<a href="/lfi.php?file=welcome.txt">lfi</a>'
            '</body></html>')

@app.route("/artists.php")
def artists():
    artist = request.args.get("artist", "1")
    conn = connect_db()
    c = conn.cursor()
    try:
        c.execute(f"SELECT name FROM artists WHERE id = '{artist}'")
        rows = c.fetchall()
        body = "<html><body><h1>Artists</h1><ul>" + \
               "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul></body></html>"
        return body, 200
    except Exception as e:
        return f"<html><body>SQL Error: {e}</body></html>", 200
    finally:
        conn.close()

@app.route("/blind.php")
def blind():
    artist = request.args.get("artist", "1")
    conn = connect_db()
    c = conn.cursor()
    try:
        c.execute(f"SELECT name FROM artists WHERE id = '{artist}'")
        rows = c.fetchall()
    except Exception:
        rows = []
    finally:
        conn.close()
    if rows:
        return "<html><body><h1>Welcome</h1><p>Artist found: " + rows[0][0] + "</p></body></html>", 200
    return "<html><body><h1>Welcome</h1><p>No artist</p></body></html>", 200

@app.route("/sleep.php")
def sleep_endpoint():
    artist = request.args.get("artist", "1")
    conn = connect_db()
    c = conn.cursor()
    try:
        c.execute(f"SELECT name FROM artists WHERE id = '{artist}'")
        rows = c.fetchall()
    except Exception:
        rows = []
    finally:
        conn.close()
    if rows:
        return "<html><body><h1>OK</h1><p>Artist: " + rows[0][0] + "</p></body></html>", 200
    return "<html><body><h1>OK</h1><p>none</p></body></html>", 200

@app.route("/xss.php")
def xss_endpoint():
    q = request.args.get("q", "")
    return f"<html><body><h1>Search</h1><p>You searched: {q}</p></body></html>", 200

@app.route("/cmd.php")
def cmd_endpoint():
    host = request.args.get("host", "")
    try:
        out = subprocess.run(host, shell=True, capture_output=True, text=True, timeout=10)
        result = out.stdout + out.stderr
    except Exception as e:
        result = str(e)
    return f"<html><body><h1>Ping</h1><pre>{result}</pre></body></html>", 200

@app.route("/ssrf.php")
def ssrf_endpoint():
    target = request.args.get("url", "")
    try:
        with urllib.request.urlopen(target, timeout=5) as resp:
            body = resp.read(2000).decode("utf-8", errors="ignore")
    except Exception as e:
        body = f"FETCH_ERROR: {e}"
    return f"<html><body><h1>Fetch</h1><pre>{body}</pre></body></html>", 200

@app.route("/lfi.php")
def lfi_endpoint():
    # INTENTIONALLY VULNERABLE — accepts any path from pages/ or absolute
    name = request.args.get("file", "welcome.txt")
    # Try relative to pages/ first, then absolute, then relative to project root
    candidates = [
        os.path.join(BASE_DIR, "pages", name),
        os.path.join(BASE_DIR, name),
        name,
    ]
    content = None
    for path in candidates:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(4000)
                break
        except Exception:
            continue
    if content is None:
        content = "READ_ERROR: file not found"
    return f"<html><body><h1>File</h1><pre>{content}</pre></body></html>", 200

if __name__ == "__main__":
    os.makedirs("pages", exist_ok=True)
    with open(os.path.join("pages", "welcome.txt"), "w") as f:
        f.write("Welcome to test site\n")
    with open(os.path.join("pages", "passwd_sim.txt"), "w") as f:
        f.write("root:x:0:0:root:/root:/bin/bash\n")
    with open(os.path.join(BASE_DIR, "secret.txt"), "w") as f:
        f.write("root:x:0:0:root:/root:/bin/bash\n")
    init_db()
    host = os.environ.get("LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("LAB_PORT", "8000"))
    app.run(host=host, port=port, debug=False)