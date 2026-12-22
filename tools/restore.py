# استرجاع المصادر من اللقطات اليومية: python3 tools/restore.py <كلمة المرور> [مجلد الإخراج=src] [التاريخ YYYY-MM-DD=الأحدث] [مجلد فرع backup=/tmp/bk]
# 1) نزّل الفرع backup:  git clone -b backup --depth 1 https://github.com/entrubia/tcw-plan /tmp/bk
# 2) شغّل هذا الملف من جذر المستودع. لعرض التواريخ المتاحة: ls /tmp/bk/s
# يفك ملفات اللقطة المختارة ثم يعيد بناء site/media من ملفات d/ في المستودع
import sys, os, json, gzip, hashlib, shutil
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
pw = sys.argv[1].encode(); out = sys.argv[2] if len(sys.argv) > 2 else "src"
day = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] != "-" else None; bk = sys.argv[4] if len(sys.argv) > 4 else "/tmp/bk"
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
salt = bytes.fromhex(open(os.path.join(bk, "s", "salt.hex")).read().strip())
A = AESGCM(hashlib.pbkdf2_hmac("sha256", pw, salt, 310000, 32)); dec = lambda b: A.decrypt(b[:12], b[12:], None)
snaps = sorted(f[:-4] for f in os.listdir(os.path.join(bk, "s")) if f.endswith(".bin"))
day = day or snaps[-1]; print("اللقطات المتاحة:", " · ".join(snaps), "| المختارة:", day)
man = json.loads(gzip.decompress(dec(open(os.path.join(bk, "s", day + ".bin"), "rb").read())))
for n, (i, size, mode) in man.items():
    body = dec(open(os.path.join(bk, "o", i + ".bin"), "rb").read())
    data = gzip.decompress(body[1:]) if body[:1] == b"z" else body[1:]
    p = os.path.join(out, n); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "wb").write(data); os.chmod(p, mode)
print("الملفات:", len(man))
site = os.path.join(out, "site"); mp = os.path.join(site, "media_map.json")
if os.path.exists(mp):
    ssalt = bytes.fromhex(open(os.path.join(site, "site_salt.hex")).read().strip())
    S = AESGCM(hashlib.pbkdf2_hmac("sha256", pw, ssalt, 310000, 32)); md = os.path.join(site, "media"); os.makedirs(md, exist_ok=True); miss = 0
    for f, i in json.load(open(mp)).items():
        p = os.path.join(root, "d", i + ".bin")
        if not os.path.exists(p): miss += 1; continue
        e = open(p, "rb").read(); open(os.path.join(md, f), "wb").write(S.decrypt(e[:12], e[12:], None))
    shutil.copy(os.path.join(root, "logo.png"), os.path.join(md, "logo.png"))
    print("الوسائط:", len(os.listdir(md)), "ملف" + (f" · مفقود {miss}" if miss else ""))
print("تم الاسترجاع في", out)
