"""Encrypt the demand gen map for the team page.
Usage: MAP_PASSWORD=... python3 tools/encrypt.py <map source html> <output index.html>
"""
import os, base64, json, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
pw=os.environ['MAP_PASSWORD'].strip()
src,out=sys.argv[1],sys.argv[2]
html=open(src,'rb').read()
salt=os.urandom(16); iv=os.urandom(12); it=310000
key=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=it).derive(pw.encode())
ct=AESGCM(key).encrypt(iv,html,None)
b=lambda x: base64.b64encode(x).decode()
payload=json.dumps({"s":b(salt),"i":b(iv),"n":it,"c":b(ct)})
page='''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow"><title>Youwe demand gen map</title>
<style>
:root{color-scheme:light dark}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{display:grid;place-items:center;background:#0A232C;color:#fff;font:16px/1.5 Inter,Arial,sans-serif;padding:16px}
form{width:min(100%,380px)}
h1{font:700 32px/1.05 Arial,sans-serif;letter-spacing:-.02em;margin:0 0 8px}
p{color:#c9d6db;margin:0 0 20px}
label{display:block;font-size:14px;margin-bottom:6px}
input[type=password]{width:100%;font-size:16px;padding:12px;border-radius:6px;border:1px solid #4b6570;background:#fff;color:#151515}
.row{display:flex;align-items:center;gap:8px;margin:12px 0 16px;font-size:14px}
button{width:100%;min-height:44px;font:600 16px Arial,sans-serif;background:#E40046;color:#fff;border:0;border-radius:6px;cursor:pointer}
input:focus-visible,button:focus-visible{outline:3px solid #fff;outline-offset:2px}
#err{color:#ff9db7;min-height:24px;margin-top:10px;font-size:14px}
</style></head><body>
<form id="f"><h1>Youwe demand gen map</h1><p>Internal. Enter the team password to open it.</p>
<label for="pw">Password</label><input id="pw" type="password" autocomplete="current-password" required>
<div class="row"><input id="rem" type="checkbox"><label for="rem" style="margin:0">Remember on this device</label></div>
<button type="submit">Open the map</button><div id="err" role="alert"></div></form>
<script>
{
const D=__PAYLOAD__;
const u=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function open(pw){const k0=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);const k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:u(D.s),iterations:D.n,hash:'SHA-256'},k0,{name:'AES-GCM',length:256},false,['decrypt']);const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:u(D.i)},k,u(D.c));const html=new TextDecoder().decode(pt);document.open();document.write(html);document.close();}
const f=document.getElementById('f'),err=document.getElementById('err');
let saved=null;try{saved=localStorage.getItem('ywmap')}catch(e){}
if(saved){open(saved).catch(()=>{try{localStorage.removeItem('ywmap')}catch(e){}})}
f.addEventListener('submit',async e=>{e.preventDefault();err.textContent='';const pw=document.getElementById('pw').value;try{const rem=document.getElementById('rem').checked;await open(pw);if(rem){try{localStorage.setItem('ywmap',pw)}catch(e){}}}catch(x){err.textContent='That password doesn\\'t match.'}});
}
</script></body></html>'''.replace('__PAYLOAD__',payload)
open(out,'w').write(page)
print('ok',len(page))
