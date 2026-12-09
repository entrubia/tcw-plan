# تشفير المصادر: python3 tools/pack.py <كلمة المرور> [مجلد المصادر=src]
# وسائط الموقع (site/media) لا تُضمّن لأنها محفوظة مشفّرة في d/ — تسترجعها restore.py عبر site/media_map.json
# الناتج: vault/source.bin (مستثنى من main) — يُرفع إلى الفرع backup كملف وحيد بدفع قسري (بلا سجل يتضخم)
import sys,io,os,tarfile,hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
pw=sys.argv[1].encode(); src=sys.argv[2] if len(sys.argv)>2 else "src"
root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import re
FR=re.compile(r"(^|/)((fr|fb)(_[a-z0-9]+)?|th|th2|frames|pv)(/|$)")
def skip(i):
    n=i.name
    if n.endswith("pw.txt") or "__pycache__" in n: return None
    if n=="site/media" or n.startswith("site/media/"): return None
    if FR.search(n): return None                                   # إطارات الفيديو (تُعاد من السكربتات)
    b=n.rsplit("/",1)[-1]
    if re.search(r"\.(mp4|mov|webm|m4v)$",b,re.I): return None    # ملفات الفيديو
    if b.endswith(".wav") and not b.startswith("vo"): return None  # أصوات مولّدة
    if re.match(r"(pv_|c\d+\.png$|s\d+\.png$|e1s?_\d\.png$)",b): return None  # معاينات
    return i
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w:gz") as t:
    for n in sorted(os.listdir(src)):
        t.add(os.path.join(src,n),arcname=n,filter=skip)
salt,iv=os.urandom(16),os.urandom(12)
key=hashlib.pbkdf2_hmac("sha256",pw,salt,310000,32)
os.makedirs(os.path.join(root,"vault"),exist_ok=True)
open(os.path.join(root,"vault","source.bin"),"wb").write(salt+iv+AESGCM(key).encrypt(iv,buf.getvalue(),None))
print("تم التشفير:",len(buf.getvalue())//1024,"KB")
