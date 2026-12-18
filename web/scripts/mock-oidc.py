import base64, json, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, urlencode

ACCT = "aaaaaaaa-1111-2222-3333-444444444444"
def b64(o): return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
def jwt():
    h=b64({"alg":"none","typ":"JWT"}); p=b64({"sub":ACCT,"iss":"mock","exp":int(time.time())+3600})
    return f"{h}.{p}."

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u=urlparse(self.path); q=parse_qs(u.query)
        if u.path=="/oauth2/authorize":
            ru=q.get("redirect_uri",[""])[0]; st=q.get("state",[""])[0]
            loc=ru+("&" if "?" in ru else "?")+urlencode({"code":"test-code","state":st})
            self.send_response(302); self.send_header("Location",loc); self.end_headers()
        elif u.path=="/.well-known/openid-configuration":
            body=json.dumps({"issuer":"http://127.0.0.1:19090"}).encode()
            self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
        else: self.send_response(404); self.end_headers()
    def do_POST(self):
        n=int(self.headers.get("Content-Length","0")); self.rfile.read(n)
        if self.path=="/oauth2/token":
            body=json.dumps({"access_token":jwt(),"refresh_token":"refresh-1","expires_in":3600,"token_type":"Bearer"}).encode()
            self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
        else: self.send_response(404); self.end_headers()

HTTPServer(("127.0.0.1",19090),H).serve_forever()
