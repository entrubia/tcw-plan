# نسخ احتياطي بلقطات يومية (آخر 7 أيام): python3 tools/snap.py <كلمة المرور> <مجلد المصادر> <مجلد فرع backup> [عدد اللقطات=7]
# كل ملف يُشفّر لوحده في o/<id>.bin (id = HMAC لمحتواه) — الملف اللي ما تغير ما يُرفع مرة ثانية.
# كل يوم لقطة مشفّرة s/<التاريخ>.bin فيها خريطة المسارات؛ تُحذف اللقطات الأقدم من آخر 7 والملفات اللي ما تحتاجها أي لقطة باقية.
# نفس قواعد الاستثناء القديمة: إطارات الفيديو، ملفات الفيديو، الأصوات المولّدة، المعاينات، site/media، pw.txt
import sys, os, re, io, json, gzip, hmac, hashlib, datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
pw = sys.argv[1].encode(); src = sys.argv[2]; bk = sys.argv[3]; KEEP = int(sys.argv[4]) if len(sys.argv) > 4 else 7
FR = re.compile(r"(^|/)((fr|fb)(_[a-z0-9]+)?|th|th2|frames|pv)(/|$)")
def skipped(n, isdir):
    if n.endswith("pw.txt") or "__pycache__" in n: return True
    if n == "site/media" or n.startswith("site/media/"): return True
    if FR.search(n): return True
    if isdir: return False
    b = n.rsplit("/", 1)[-1]
    if re.search(r"\.(mp4|mov|webm|m4v)$", b, re.I): return True
    if b.endswith(".wav") and not b.startswith("vo"): return True
    if re.match(r"(pv_|c\d+\.png$|s\d+\.png$|e1s?_\d\.png$)", b): return True
    return False
os.makedirs(os.path.join(bk, "o"), exist_ok=True); os.makedirs(os.path.join(bk, "s"), exist_ok=True)
sp = os.path.join(bk, "s", "salt.hex")
if not os.path.exists(sp): open(sp, "w").write(os.urandom(16).hex())
key = hashlib.pbkdf2_hmac("sha256", pw, bytes.fromhex(open(sp).read().strip()), 310000, 32); A = AESGCM(key)
def enc(b): iv = os.urandom(12); return iv + A.encrypt(iv, b, None)
def dec(b): return A.decrypt(b[:12], b[12:], None)
have = {f[:-4] for f in os.listdir(os.path.join(bk, "o"))}
man = {}; new = 0; newb = 0
for dp, dns, fns in os.walk(src):
    rel = os.path.relpath(dp, src).replace(os.sep, "/"); rel = "" if rel == "." else rel + "/"
    dns[:] = sorted(d for d in dns if not skipped(rel + d, True))
    for f in sorted(fns):
        n = rel + f; p = os.path.join(dp, f)
        if skipped(n, False) or os.path.islink(p): continue
        data = open(p, "rb").read()
        i = hmac.new(key, hashlib.sha256(data).digest(), "sha256").hexdigest()[:32]
        man[n] = [i, len(data), os.stat(p).st_mode & 0o777]
        if i not in have:
            z = gzip.compress(data, 6, mtime=0); body = b"z" + z if len(z) < len(data) else b"r" + data
            open(os.path.join(bk, "o", i + ".bin"), "wb").write(enc(body)); have.add(i); new += 1; newb += len(data)
today = datetime.date.today().isoformat()
open(os.path.join(bk, "s", today + ".bin"), "wb").write(enc(gzip.compress(json.dumps(man, ensure_ascii=False).encode(), mtime=0)))
snaps = sorted(f for f in os.listdir(os.path.join(bk, "s")) if f.endswith(".bin"))
for f in snaps[:-KEEP]: os.remove(os.path.join(bk, "s", f))
snaps = snaps[-KEEP:]; need = set()
for f in snaps: need |= {v[0] for v in json.loads(gzip.decompress(dec(open(os.path.join(bk, "s", f), "rb").read()))).values()}
gone = [i for i in have if i not in need]
for i in gone: os.remove(os.path.join(bk, "o", i + ".bin"))
print(json.dumps({"files": len(man), "size_mb": round(sum(v[1] for v in man.values()) / 1e6, 1), "new_files": new, "new_mb": round(newb / 1e6, 1),
                  "removed_objects": len(gone), "snapshots": [s[:-4] for s in snaps]}, ensure_ascii=False))
