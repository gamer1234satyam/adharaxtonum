#!/usr/bin/env python3
"""
e-Shram Aadhaar → Mobile API  (single file, hybrid RSA-OAEP + AES-CBC)
Endpoint:  GET /aadhar?no=<12-digit-aadhaar>

Run:  python app.py
"""
import os, io, re, json, base64, subprocess, time, sys
from collections import Counter
from flask import Flask, request, jsonify

import requests
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA1, SHA256
from Crypto.Util.Padding import pad
try:
    from PIL import Image, ImageOps, ImageFilter
    HAVE_PIL = True
except Exception:
    HAVE_PIL = False

# ── Config ────────────────────────────────────────────────────────────
BASE = "https://registerapi.eshram.gov.in/sms-service/"
SUBSCRIPTION_KEY = "6bcd8aac3822462a8574f3009c220e2a"
APP_ORIGIN = "MQC0LP"
# Optional: drop a CapSolver API key to make OCR near-perfect saturation
CAPSOLVER_KEY = os.environ.get("CAPSOLVER_API_KEY", "")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36",
    "Content-Type": "application/json",
    "ocp-apim-subscription-key": SUBSCRIPTION_KEY,
    "apporiginbrowse": APP_ORIGIN,
    "ocp-apim-trace": "true",
    "Ad_Hashed": "adhashed",
    "origin": "https://register.eshram.gov.in",
    "referer": "https://register.eshram.gov.in/",
}
SESSION = requests.Session()
SESSION.headers.update(HEADERS)
ZERO_IV = b"\x00" * 16
WL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

app = Flask(__name__)


# ── Crypto (matches live e-Shram frontend) ─────────────────────────────
def b64f(s):
    s = s.strip(); m = len(s) % 4
    if m: s += "=" * (4 - m)
    return base64.b64decode(s)

def fetch_server_pubkey():
    r = SESSION.get(BASE + "api/v1/public-key",
                    headers={"Content-Type": "application/json", "Skip_Auth": "publickey"},
                    timeout=20)
    r.raise_for_status()
    b = r.text.strip()
    ls = [b[i:i + 64] for i in range(0, len(b), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(ls) + "\n-----END PUBLIC KEY-----"

def build_encrypted_request(payload):
    priv = RSA.generate(2048)
    payload["clientPublicKeyB64"] = base64.b64encode(
        priv.publickey().export_key("DER")).decode()
    plain = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    aes_secret = os.urandom(32).hex()
    salt = os.urandom(16).hex()
    key = __import__("hashlib").pbkdf2_hmac(
        "sha256", aes_secret.encode(), salt.encode(), 65536, 32)
    ct = AES.new(key, AES.MODE_CBC, ZERO_IV).encrypt(pad(plain.encode(), 16))
    rsa = PKCS1_OAEP.new(RSA.import_key(fetch_server_pubkey()), hashAlgo=SHA1)
    env = {
        "encryptedPid": base64.b64encode(ct).decode(),
        "encryptedAesKey": base64.b64encode(rsa.encrypt(aes_secret.encode())).decode(),
        "encryptedSalt": base64.b64encode(rsa.encrypt(salt.encode())).decode(),
    }
    return env, priv

def decrypt_response(data, priv):
    if not isinstance(data, dict) or not all(data.get(k) for k in
            ("encryptedAesKey", "encryptedData", "saltValue")):
        return data
    secret = PKCS1_OAEP.new(priv, hashAlgo=SHA256).decrypt(
        base64.b64decode(data["encryptedAesKey"])).decode()
    key = __import__("hashlib").pbkdf2_hmac(
        "sha256", secret.encode(), data["saltValue"].encode(), 65536, 32)
    pt = AES.new(key, AES.MODE_CBC, ZERO_IV).decrypt(base64.b64decode(data["encryptedData"]))
    pt = pt[:-pt[-1]]
    try:
        return json.loads(pt.decode())
    except Exception:
        return pt.decode(errors="ignore")


# ── OCR ───────────────────────────────────────────────────────────────
def _tesseract(png):
    if not HAVE_PIL:
        return []
    try:
        im = Image.open(io.BytesIO(png)).convert("L")
        W, H = im.size
        base = im.resize((W * 6, H * 6), Image.LANCZOS)
        variants = []
        for th in (None, 135, 160, 185):
            variants.append(base if th is None else base.point(lambda p: 255 if p > th else 0))
        variants.append(base.filter(ImageFilter.MedianFilter(3)))
        variants.append(base.filter(ImageFilter.SHARPEN))
        cands = []
        for v in variants:
            buf = io.BytesIO(); v.save(buf, format="PNG")
            for psm in ("7", "8"):
                for oem in ("1", "0"):
                    try:
                        r = subprocess.run(
                            ["tesseract", "stdin", "stdout", "--psm", psm, "--oem", oem,
                             "-c", f"tessedit_char_whitelist={WL}"],
                            input=buf.getvalue(), capture_output=True, timeout=6)
                        t = re.sub(r"[^A-Za-z0-9]", "", r.stdout.decode())
                        if r.returncode == 0 and 4 <= len(t) <= 8:
                            cands.append(t)
                    except Exception:
                        pass
        return cands
    except Exception:
        return []

def _ocr_space(png):
    try:
        r = requests.post("https://api.ocr.space/parse/image",
            data={"base64Image": "data:image/png;base64," + base64.b64encode(png).decode(),
                  "apikey": "K88603680688957", "language": "eng",
                  "OCREngine": 2, "scale": True, "isOverlayRequired": False},
            timeout=15)
        t = "".join(r.json().get("ParsedResults", [{}])[0].get("ParsedText", "").split())
        t = re.sub(r"[^A-Za-z0-9]", "", t)
        return t if 4 <= len(t) <= 8 else ""
    except Exception:
        return ""

def _capsolver(png):
    if not CAPSOLVER_KEY:
        return ""
    try:
        task_id = requests.post("https://api.capsolver.com/createTask",
            json={"clientKey": CAPSOLVER_KEY,
                  "task": {"type": "ImageToTextTask",
                           "image": base64.b64encode(png).decode(),
                           "module": "common"}},
            timeout=15).json().get("taskId")
        if not task_id:
            return ""
        for _ in range(20):
            time.sleep(2.5)
            g = requests.post("https://api.capsolver.com/getTaskResult",
                json={"clientKey": CAPSOLVER_KEY, "taskId": task_id},
                timeout=15).json()
            if g.get("status") == "ready":
                t = re.sub(r"[^A-Za-z0-9]", "", g.get("solution", {}).get("text", ""))
                return t if 4 <= len(t) <= 8 else ""
        return ""
    except Exception:
        return ""

def ocr_candidates(png):
    pool = []
    if CAPSOLVER_KEY:
        t = _capsolver(png)
        if t: pool.append(t)
    space = _ocr_space(png)
    if space: pool.append(space)
    pool += _tesseract(png)
    # rank: majority vote, length ~5-6 preferred
    cnt = Counter(pool)
    ranked = [t for t, _ in cnt.most_common()]
    seen = set(); out = []
    for x in ranked:
        if x not in seen:
            seen.add(x); out.append(x)
    # put a length-6 guess first (captcha is 6 chars)
    six = [x for x in out if len(x) == 6]
    rest = [x for x in out if len(x) != 6]
    return (six + rest)[:10]


# ── e-Shram client ────────────────────────────────────────────────────
def send_otp(aadhaar):
    aadhaar = str(aadhaar)
    for attempt in range(1, 6):
        cap = SESSION.post(BASE + "api/v1/generateImgCaptcha/",
                           json={}, timeout=20).json()["data"]
        ck = cap["captchaKey"].split("EXN59S")[0]
        key = b64f(ck).decode()[3:-4]
        png = b64f(cap["captchaValue"])
        candidates = ocr_candidates(png)
        if not candidates:
            candidates = ["dummy"]
        for cval in candidates:
            env, priv = build_encrypted_request({
                "aadhar": int(aadhaar),
                "captcha": {"cKey": key, "cVal": cval},
            })
            r = SESSION.post(BASE + "api/v1/nduw/otpSendByAadhaar/",
                             json=env, timeout=30)
            res = r.json()
            msg = (res.get("message") or "").lower()
            if res.get("code") == 1:
                mobile = decrypt_response(res.get("data"), priv)
                if isinstance(mobile, str):
                    mobile = mobile.strip().strip('"')
                return {"success": True, "mobile": mobile,
                        "aadhaar_masked": f"{aadhaar[:4]}XXXX{aadhaar[-4:]}",
                        "attempt": attempt}
            if "captcha" in msg or "does not match" in msg:
                continue
            # terminal business response (e.g. aadhaar not found)
            return {"success": False, "code": res.get("code"),
                    "message": res.get("message"), "attempt": attempt}
    return {"success": False, "message": "Could not solve captcha after 5 tries"}


# ── API ───────────────────────────────────────────────────────────────
@app.route("/aadhar", methods=["GET"])
def aadhar():
    no = (request.args.get("no") or "").replace(" ", "").strip()
    if len(no) != 12 or not no.isdigit():
        return jsonify({"success": False, "error": "Invalid Aadhaar (need 12 digits)"}), 400
    try:
        return jsonify(send_otp(no))
    except Exception as e:
        return jsonify({"success": False, "error": f"{type(e).__name__}: {e}"}), 500


if __name__ == "__main__":
    print("e-Shram Aadhaar API running →  http://0.0.0.0:5000/aadhar?no=XXXXXXXXXXXX")
    app.run(host="0.0.0.0", port=5000, threaded=True)
