"""
EchoTrap - Phase 2 - HARDENED CLIENT WEB APP (single-page chat)
==============================================================
Thin entrypoint. The browser is a single-page chat with session history kept in
localStorage (no login, no database). It POSTs each prompt to /api/chat, which
relays to the gateway over mutual TLS (the browser cannot do mTLS itself) and
returns the reply rendered as Markdown.

Runs on http://127.0.0.1:5001
"""
import functools
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import markdown  # noqa: E402
import requests  # noqa: E402
from flask import Flask, Response, jsonify, request  # noqa: E402

from echotrap import hybrid, pinning, tls  # noqa: E402
from echotrap.config import load_config  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CERTS = os.path.join(HERE, "..", "certs")
CFG = load_config()
ENDPOINT = CFG.gateway_endpoint_v2 if CFG.client_e2ee else CFG.gateway_endpoint
PIN = pinning.load_pin(CERTS)


@functools.lru_cache(maxsize=1)
def _session():
    """mTLS session that also pins the gateway's public key (if a pin exists)."""
    return tls.client_session(CERTS, pin=PIN)


@functools.lru_cache(maxsize=1)
def _keys():
    return (
        hybrid.load_public_key_from_cert(os.path.join(CERTS, "server.crt")),
        hybrid.load_private_key(os.path.join(CERTS, "client.key")),
    )


app = Flask(__name__)


def render_markdown(text):
    return markdown.markdown(text or "", extensions=["tables", "fenced_code", "nl2br"])


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>EchoTrap</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Schibsted+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;color:#ededf6;font-family:'Schibsted Grotesk',system-ui,sans-serif;
     background:#0a0a12}
.app{display:flex;height:100vh;overflow:hidden}
.sidebar{width:260px;flex:0 0 auto;display:flex;flex-direction:column;border-right:1px solid rgba(255,255,255,.07);background:rgba(255,255,255,.02)}
.sbtop{padding:16px}
.newbtn{width:100%;display:flex;align-items:center;justify-content:center;gap:8px;cursor:pointer;
        background:linear-gradient(135deg,#6d5efc,#a78bfa);color:#fff;border:0;border-radius:12px;
        padding:11px;font-family:inherit;font-size:14px;font-weight:600;box-shadow:0 6px 16px rgba(109,94,252,.35)}
.slabel{padding:4px 18px;font-size:11px;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:#6f6f86}
.sessions{flex:1;overflow-y:auto;padding:4px 10px 14px}
.session{display:flex;align-items:center;gap:6px;padding:9px 11px;border-radius:10px;cursor:pointer;color:#c7c6d6;font-size:14px}
.session:hover{background:rgba(255,255,255,.05)}
.session.active{background:rgba(124,108,255,.16);color:#fff}
.stitle{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sdel{background:transparent;border:0;color:#8f8ea8;cursor:pointer;font-size:16px;line-height:1;padding:2px 4px;border-radius:6px;opacity:0;flex:0 0 auto}
.session:hover .sdel{opacity:1}
.sdel:hover{color:#ff8a9b;background:rgba(255,93,122,.12)}
.chat{flex:1;min-width:0;display:flex;flex-direction:column;
      background:radial-gradient(1000px 560px at 30% -10%, rgba(124,108,255,.16), transparent 60%),radial-gradient(900px 560px at 100% 0%, rgba(167,139,250,.09), transparent 60%),linear-gradient(rgba(255,255,255,.02) 1px, transparent 1px) 0 0/40px 40px,linear-gradient(90deg, rgba(255,255,255,.02) 1px, transparent 1px) 0 0/40px 40px}
header{flex:0 0 auto;border-bottom:1px solid rgba(255,255,255,.07);background:rgba(10,10,18,.5)}
.hwrap{display:flex;align-items:center;gap:12px;padding:16px 28px}
.mark{width:32px;height:32px;border-radius:10px;background:linear-gradient(135deg,#6d5efc,#a78bfa);color:#fff;display:flex;align-items:center;justify-content:center;font-size:16px;box-shadow:0 4px 16px rgba(109,94,252,.5)}
.brand{font-weight:600;font-size:16px}
.pill{margin-left:auto;display:flex;align-items:center;gap:7px;background:rgba(124,108,255,.14);border:1px solid rgba(124,108,255,.3);color:#c9c2ff;font-size:12.5px;font-weight:500;padding:6px 13px;border-radius:999px}
.pill .d{width:7px;height:7px;border-radius:50%;background:#8b7bff;box-shadow:0 0 8px #8b7bff}
#messages{flex:1 1 auto;min-height:0;overflow-y:auto}
.msgs{width:100%;max-width:820px;margin:0 auto;padding:24px 28px 30px;display:flex;flex-direction:column;gap:14px}
.row{display:flex}
.row.me{justify-content:flex-end}
.me-b{max-width:74%;background:linear-gradient(135deg,#6d5efc,#a78bfa);color:#fff;padding:12px 17px;border-radius:18px;border-bottom-right-radius:5px;font-size:15px;white-space:pre-wrap;word-wrap:break-word}
.ai-b{max-width:86%;background:rgba(255,255,255,.055);border:1px solid rgba(255,255,255,.09);padding:14px 18px;border-radius:18px;border-bottom-left-radius:5px;font-size:15px;line-height:1.6;color:#ededf6;min-width:0;overflow-x:auto}
.ai-b p{margin:0 0 10px}.ai-b p:last-child{margin:0}
.ai-b strong{font-weight:600;color:#fff}
.ai-b ul,.ai-b ol{margin:8px 0;padding-left:22px}.ai-b li{margin:4px 0}
.ai-b code{font-family:ui-monospace,Consolas,monospace;background:rgba(255,255,255,.1);padding:2px 6px;border-radius:5px;font-size:.88em}
.ai-b pre{background:rgba(0,0,0,.35);padding:12px 14px;border-radius:10px;overflow-x:auto;margin:10px 0}.ai-b pre code{background:none;padding:0}
.ai-b table{border-collapse:collapse;margin:10px 0;font-size:14px}
.ai-b th,.ai-b td{border:1px solid rgba(255,255,255,.16);padding:7px 11px;text-align:left}.ai-b th{background:rgba(255,255,255,.06);font-weight:600}
.ai-b h1,.ai-b h2,.ai-b h3{margin:12px 0 6px;font-weight:600;line-height:1.25}.ai-b h1{font-size:20px}.ai-b h2{font-size:18px}.ai-b h3{font-size:16px}
.ai-b a{color:#a99fff}
.err-b{max-width:86%;background:rgba(255,93,122,.08);border:1px solid rgba(255,93,122,.3);color:#ffd7dd;padding:13px 16px;border-radius:16px;border-bottom-left-radius:5px;font-size:14.5px;line-height:1.5}
.blocked-b{max-width:86%;background:rgba(124,108,255,.08);border:1px solid rgba(124,108,255,.35);border-radius:16px;border-bottom-left-radius:5px;padding:16px 18px;display:flex;gap:13px;align-items:flex-start}
.blocked-b .lock{font-size:24px;flex:0 0 auto}
.blocked-b .bt{font-weight:600;margin-bottom:4px}
.blocked-b .bd{color:#b9b8cc;font-size:13.5px;line-height:1.5;word-break:break-word}
.typing{display:inline-flex;gap:5px}.typing i{width:7px;height:7px;border-radius:50%;background:#a99fff;animation:blink 1.2s ease-in-out infinite}
.typing i:nth-child(2){animation-delay:.15s}.typing i:nth-child(3){animation-delay:.3s}
@keyframes blink{0%,60%,100%{opacity:.3}30%{opacity:1}}
.empty{color:#6f6f86;font-size:15px;text-align:center;padding:60px 0}
.comp{flex:0 0 auto;border-top:1px solid rgba(255,255,255,.07);background:rgba(10,10,18,.5)}
.cwrap{width:100%;max-width:820px;margin:0 auto;display:flex;gap:12px;align-items:center;padding:16px 28px}
#input{flex:1;min-width:0;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:13px 16px;font-family:inherit;font-size:15px;color:#ededf6;outline:none}
#input::placeholder{color:#6f6f86}#input:focus{border-color:#a78bfa}
.send{width:48px;height:48px;border:0;border-radius:14px;background:linear-gradient(135deg,#6d5efc,#a78bfa);color:#fff;font-size:18px;cursor:pointer;box-shadow:0 6px 18px rgba(109,94,252,.45);flex:0 0 auto}
@media (max-width:720px){.sidebar{display:none}}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
</style>
</head>
<body>
<div class="app">
  <aside class="sidebar">
    <div class="sbtop"><button class="newbtn" id="newbtn">&#43; New chat</button></div>
    <div class="slabel">Sessions</div>
    <div class="sessions" id="sessions"></div>
  </aside>
  <section class="chat">
    <header><div class="hwrap">
      <div class="mark">&#10038;</div><div class="brand">EchoTrap</div>
      <div class="pill"><span class="d"></span>mutual TLS + key pin + E2E encrypted</div>
    </div></header>
    <div id="messages"></div>
    <form class="comp" id="form"><div class="cwrap">
      <input id="input" placeholder="Ask anything" aria-label="Message" autocomplete="off" autofocus>
      <button class="send" type="submit" aria-label="Send">&#8593;</button>
    </div></form>
  </section>
</div>
<script>
(function(){
  var KEY='echotrap.v2.sessions', AKEY='echotrap.v2.active';
  var sessions=[], activeId=null, busy=false;
  var $=function(s){return document.querySelector(s)};
  function uid(){return 's'+Date.now().toString(36)+Math.random().toString(36).slice(2,6)}
  function esc(t){var d=document.createElement('div');d.textContent=(t==null?'':t);return d.innerHTML}
  function load(){
    try{sessions=JSON.parse(localStorage.getItem(KEY))||[];activeId=localStorage.getItem(AKEY)}catch(e){sessions=[]}
    if(!sessions.length){sessions=[{id:uid(),title:'New chat',messages:[]}];activeId=sessions[0].id}
    if(!sessions.filter(function(s){return s.id===activeId}).length){activeId=sessions[0].id}
  }
  function save(){try{localStorage.setItem(KEY,JSON.stringify(sessions));localStorage.setItem(AKEY,activeId)}catch(e){}}
  function active(){return sessions.filter(function(s){return s.id===activeId})[0]}
  function newChat(){sessions.unshift({id:uid(),title:'New chat',messages:[]});activeId=sessions[0].id;save();renderAll();$('#input').focus()}
  function delChat(id){
    sessions=sessions.filter(function(s){return s.id!==id});
    if(!sessions.length){sessions=[{id:uid(),title:'New chat',messages:[]}]}
    if(!sessions.filter(function(s){return s.id===activeId}).length){activeId=sessions[0].id}
    save();renderAll();
  }
  function renderSessions(){
    var box=$('#sessions');box.innerHTML='';
    sessions.forEach(function(s){
      var el=document.createElement('div');el.className='session'+(s.id===activeId?' active':'');
      el.innerHTML='<span class="stitle"></span><button class="sdel" title="Delete">&times;</button>';
      el.querySelector('.stitle').textContent=s.title||'New chat';
      el.querySelector('.stitle').onclick=function(){activeId=s.id;save();renderAll()};
      el.querySelector('.sdel').onclick=function(e){e.stopPropagation();delChat(s.id)};
      box.appendChild(el);
    });
  }
  function bubbleHtml(m){
    if(m.role==='user')return '<div class="row me"><div class="me-b">'+esc(m.text)+'</div></div>';
    if(m.role==='ai')return '<div class="row"><div class="ai-b">'+(m.html||'')+'</div></div>';
    if(m.role==='blocked')return '<div class="row"><div class="blocked-b"><div class="lock">&#128274;</div><div><div class="bt">Your message was never sent</div><div class="bd">'+esc(m.text)+'</div></div></div></div>';
    return '<div class="row"><div class="err-b">'+esc(m.text)+'</div></div>';
  }
  function renderMessages(){
    var box=$('#messages'), s=active();
    if(!s.messages.length){box.innerHTML='<div class="empty">Say hi. This time it stays private.</div>';return}
    box.innerHTML='<div class="msgs">'+s.messages.map(bubbleHtml).join('')+'</div>';
    box.scrollTop=box.scrollHeight;
  }
  function renderAll(){renderSessions();renderMessages()}
  function sendMessage(text){
    text=(text||'').trim();
    if(busy||!text)return;busy=true;
    var s=active();
    s.messages.push({role:'user',text:text});
    if(s.title==='New chat')s.title=text.slice(0,42);
    save();renderMessages();renderSessions();
    var msgs=$('#messages').querySelector('.msgs');
    msgs.insertAdjacentHTML('beforeend','<div class="row" id="typing"><div class="ai-b"><span class="typing"><i></i><i></i><i></i></span></div></div>');
    $('#messages').scrollTop=$('#messages').scrollHeight;
    fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({prompt:text})})
      .then(function(r){return r.json()})
      .then(function(j){
        if(j.blocked)s.messages.push({role:'blocked',text:j.error});
        else if(j.error)s.messages.push({role:'error',text:j.error});
        else s.messages.push({role:'ai',html:j.reply_html});
      })
      .catch(function(e){s.messages.push({role:'error',text:'Request failed: '+e})})
      .then(function(){busy=false;save();renderMessages()});
  }
  $('#form').addEventListener('submit',function(e){e.preventDefault();var i=$('#input');var v=i.value;i.value='';sendMessage(v)});
  $('#newbtn').addEventListener('click',newChat);
  load();renderAll();
})();
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")


def _ask_gateway(prompt):
    """Send one prompt; returns the reply text. Raises requests/EnvelopeError."""
    if not CFG.client_e2ee:
        resp = _session().post(ENDPOINT, json={"prompt": prompt}, timeout=35)
        resp.raise_for_status()
        return resp.json().get("reply", "(no reply field)")
    gateway_pub, client_priv = _keys()
    envelope = hybrid.encrypt({"prompt": prompt}, gateway_pub, "req")
    resp = _session().post(ENDPOINT, json=envelope, timeout=35)
    if resp.status_code != 200:
        resp.raise_for_status()
    payload, _ = hybrid.decrypt(resp.json(), client_priv, "res", expect_id=envelope["id"])
    return payload.get("reply", "(no reply field)")


@app.post("/api/chat")
def api_chat():
    data = request.get_json(silent=True) or {}
    prompt = (data.get("prompt") or "").strip()
    if not prompt:
        return jsonify(error="empty prompt")
    try:
        return jsonify(reply_html=render_markdown(_ask_gateway(prompt)))
    except pinning.PinMismatch as exc:
        return jsonify(
            blocked=True,
            error=(
                "Public-key pin mismatch: the server's certificate chains to our CA, but its "
                f"key is not the pinned one, so the connection was dropped. [{exc}]"
            ),
        )
    except requests.exceptions.SSLError as exc:
        # urllib3 wraps our PinMismatch; detect it by message.
        if "pin mismatch" in str(exc):
            return jsonify(
                blocked=True,
                error=(
                    "Public-key pin mismatch: the certificate chains to our CA, but its key "
                    f"is not the pinned one, so the connection was dropped. [{exc}]"
                ),
            )
        return jsonify(
            blocked=True,
            error=(
                "TLS handshake failed. The certificate was not signed by a trusted "
                f"authority, so the connection was rejected. [{exc}]"
            ),
        )
    except requests.HTTPError as exc:
        code = exc.response.status_code
        try:
            body = exc.response.json()
        except ValueError:
            body = {}
        if code == 403:
            msg = ("Blocked by the gateway's semantic firewall (possible prompt injection: "
                   f"{', '.join(body.get('rules', []))}).")
        elif code == 429:
            msg = (f"Rate limit hit ({body.get('event', 'rate_limited')}); "
                   f"retry in {body.get('retry_after', '?')}s.")
        else:
            msg = f"Gateway refused the request ({code}): {body.get('error', exc)}"
        return jsonify(error=msg)
    except hybrid.EnvelopeError as exc:
        return jsonify(error=f"Reply failed end-to-end verification: {exc}")
    except requests.RequestException as exc:
        return jsonify(error=f"Request failed: {exc}")


if __name__ == "__main__":
    print("[secure_app] serving UI on http://127.0.0.1:5001")
    print(f"[secure_app] mTLS -> {ENDPOINT} (client cert + CA trust + key pin + E2E encryption)")
    app.run(host="127.0.0.1", port=5001, debug=False)
