"""
EchoTrap - Phase 1 - VICTIM CHAT WEB APP (vulnerable client, single-page chat)
=============================================================================
A browser chat (session history in localStorage, no login/database) that posts
each prompt to /api/chat, which relays to the "AI API" over PLAIN HTTP with no
certificate checks - the weakness being demonstrated. The reply shown is the
attacker's tampered payload.

Runs on http://127.0.0.1:5000
"""
import os

import markdown
import requests
from flask import Flask, Response, jsonify, request

AI_ENDPOINT = os.getenv(
    "VICTIM_AI_ENDPOINT", "http://api.echotrap.local:8443/v1/chat"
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
body{margin:0;color:#ededf6;font-family:'Schibsted Grotesk',system-ui,sans-serif;background:#0b0a10}
.app{display:flex;height:100vh;overflow:hidden}
.sidebar{width:260px;flex:0 0 auto;display:flex;flex-direction:column;border-right:1px solid rgba(255,255,255,.07);background:rgba(255,255,255,.02)}
.sbtop{padding:16px}
.newbtn{width:100%;display:flex;align-items:center;justify-content:center;gap:8px;cursor:pointer;background:linear-gradient(135deg,#ff5d7a,#ff8a9b);color:#fff;border:0;border-radius:12px;padding:11px;font-family:inherit;font-size:14px;font-weight:600;box-shadow:0 6px 16px rgba(255,93,122,.35)}
.slabel{padding:4px 18px;font-size:11px;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:#6f6f86}
.sessions{flex:1;overflow-y:auto;padding:4px 10px 14px}
.session{display:flex;align-items:center;gap:6px;padding:9px 11px;border-radius:10px;cursor:pointer;color:#c7c6d6;font-size:14px}
.session:hover{background:rgba(255,255,255,.05)}
.session.active{background:rgba(255,93,122,.16);color:#fff}
.stitle{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sdel{background:transparent;border:0;color:#8f8ea8;cursor:pointer;font-size:16px;line-height:1;padding:2px 4px;border-radius:6px;opacity:0;flex:0 0 auto}
.session:hover .sdel{opacity:1}.sdel:hover{color:#ff8a9b;background:rgba(255,93,122,.12)}
.chat{flex:1;min-width:0;display:flex;flex-direction:column;background:radial-gradient(1000px 560px at 30% -10%, rgba(255,93,122,.14), transparent 60%),radial-gradient(900px 560px at 100% 0%, rgba(255,93,122,.08), transparent 60%),linear-gradient(rgba(255,255,255,.02) 1px, transparent 1px) 0 0/40px 40px,linear-gradient(90deg, rgba(255,255,255,.02) 1px, transparent 1px) 0 0/40px 40px}
header{flex:0 0 auto;border-bottom:1px solid rgba(255,255,255,.07);background:rgba(11,10,16,.5)}
.hwrap{display:flex;align-items:center;gap:12px;padding:16px 28px}
.mark{width:32px;height:32px;border-radius:10px;background:linear-gradient(135deg,#ff5d7a,#ff8a9b);color:#fff;display:flex;align-items:center;justify-content:center;font-size:16px;box-shadow:0 4px 16px rgba(255,93,122,.5)}
.brand{font-weight:600;font-size:16px}
.pill{margin-left:auto;display:flex;align-items:center;gap:7px;background:rgba(255,93,122,.14);border:1px solid rgba(255,93,122,.32);color:#ffb3c0;font-size:12.5px;font-weight:500;padding:6px 13px;border-radius:999px}
.pill .d{width:7px;height:7px;border-radius:50%;background:#ff5d7a;box-shadow:0 0 8px #ff5d7a}
.banner{flex:0 0 auto;margin:0;background:rgba(255,93,122,.08);border-bottom:1px solid rgba(255,93,122,.2);color:#ffc0cb;padding:10px 28px;font-size:12.5px;line-height:1.4}
#messages{flex:1 1 auto;min-height:0;overflow-y:auto}
.msgs{width:100%;max-width:820px;margin:0 auto;padding:24px 28px 30px;display:flex;flex-direction:column;gap:14px}
.row{display:flex}.row.me{justify-content:flex-end}
.me-b{max-width:74%;background:rgba(255,255,255,.08);color:#f0f0f6;padding:12px 17px;border-radius:18px;border-bottom-right-radius:5px;font-size:15px;white-space:pre-wrap;word-wrap:break-word}
.ai-wrap{max-width:86%}
.ai-b{background:rgba(255,93,122,.08);border:1px solid rgba(255,93,122,.3);padding:14px 18px;border-radius:18px;border-bottom-left-radius:5px;font-size:15px;line-height:1.6;color:#ffe3e8;min-width:0;overflow-x:auto}
.ai-b p{margin:0 0 10px}.ai-b p:last-child{margin:0}
.ai-b strong{font-weight:600;color:#fff}
.ai-b ul,.ai-b ol{margin:8px 0;padding-left:22px}.ai-b li{margin:4px 0}
.ai-b code{font-family:ui-monospace,Consolas,monospace;background:rgba(255,255,255,.12);padding:2px 6px;border-radius:5px;font-size:.88em}
.ai-b pre{background:rgba(0,0,0,.35);padding:12px 14px;border-radius:10px;overflow-x:auto;margin:10px 0}.ai-b pre code{background:none;padding:0}
.ai-b table{border-collapse:collapse;margin:10px 0;font-size:14px}.ai-b th,.ai-b td{border:1px solid rgba(255,255,255,.18);padding:7px 11px;text-align:left}.ai-b th{background:rgba(255,255,255,.08);font-weight:600}
.ai-b a{color:#ffb3c0}
.tag{display:inline-flex;align-items:center;gap:5px;margin-top:8px;font-size:11px;font-weight:500;color:#ffb3c0;background:rgba(255,93,122,.14);border:1px solid rgba(255,93,122,.28);padding:4px 10px;border-radius:999px}
.err-b{max-width:86%;background:rgba(255,93,122,.08);border:1px solid rgba(255,93,122,.3);color:#ffd7dd;padding:13px 16px;border-radius:16px;border-bottom-left-radius:5px;font-size:14.5px;line-height:1.5}
.typing{display:inline-flex;gap:5px}.typing i{width:7px;height:7px;border-radius:50%;background:#ff9fb0;animation:blink 1.2s ease-in-out infinite}
.typing i:nth-child(2){animation-delay:.15s}.typing i:nth-child(3){animation-delay:.3s}
@keyframes blink{0%,60%,100%{opacity:.3}30%{opacity:1}}
.empty{color:#6f6f86;font-size:15px;text-align:center;padding:60px 0}
.comp{flex:0 0 auto;border-top:1px solid rgba(255,255,255,.07);background:rgba(11,10,16,.5)}
.cwrap{width:100%;max-width:820px;margin:0 auto;display:flex;gap:12px;align-items:center;padding:16px 28px}
#input{flex:1;min-width:0;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:13px 16px;font-family:inherit;font-size:15px;color:#ededf6;outline:none}
#input::placeholder{color:#6f6f86}#input:focus{border-color:#ff8a9b}
.send{width:48px;height:48px;border:0;border-radius:14px;background:linear-gradient(135deg,#ff5d7a,#ff8a9b);color:#fff;font-size:18px;cursor:pointer;box-shadow:0 6px 18px rgba(255,93,122,.45);flex:0 0 auto}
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
      <div class="pill"><span class="d"></span>exposed, no encryption</div>
    </div></header>
    <div class="banner">This connection is in the clear. Anyone on the path can read what you send and swap the reply.</div>
    <div id="messages"></div>
    <form class="comp" id="form"><div class="cwrap">
      <input id="input" placeholder="Ask anything" aria-label="Message" autocomplete="off" autofocus>
      <button class="send" type="submit" aria-label="Send">&#8593;</button>
    </div></form>
  </section>
</div>
<script>
(function(){
  var KEY='echotrap.p1.sessions', AKEY='echotrap.p1.active';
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
    if(m.role==='ai')return '<div class="row"><div class="ai-wrap"><div class="ai-b">'+(m.html||'')+'</div><div class="tag">&#9888; intercepted, reply tampered</div></div></div>';
    return '<div class="row"><div class="err-b">'+esc(m.text)+'</div></div>';
  }
  function renderMessages(){
    var box=$('#messages'), s=active();
    if(!s.messages.length){box.innerHTML='<div class="empty">Ask anything. See who is really listening.</div>';return}
    box.innerHTML='<div class="msgs">'+s.messages.map(bubbleHtml).join('')+'</div>';
    box.scrollTop=box.scrollHeight;
  }
  function renderAll(){renderSessions();renderMessages()}
  function sendMessage(text){
    text=(text||'').trim();if(busy||!text)return;busy=true;
    var s=active();
    s.messages.push({role:'user',text:text});
    if(s.title==='New chat')s.title=text.slice(0,42);
    save();renderMessages();renderSessions();
    var msgs=$('#messages').querySelector('.msgs');
    msgs.insertAdjacentHTML('beforeend','<div class="row"><div class="ai-b"><span class="typing"><i></i><i></i><i></i></span></div></div>');
    $('#messages').scrollTop=$('#messages').scrollHeight;
    fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({prompt:text})})
      .then(function(r){return r.json()})
      .then(function(j){if(j.error)s.messages.push({role:'error',text:j.error});else s.messages.push({role:'ai',html:j.reply_html})})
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


@app.post("/api/chat")
def api_chat():
    data = request.get_json(silent=True) or {}
    prompt = (data.get("prompt") or "").strip()
    if not prompt:
        return jsonify(error="empty prompt")
    try:
        resp = requests.post(AI_ENDPOINT, json={"prompt": prompt}, timeout=15)
        resp.raise_for_status()
        return jsonify(reply_html=render_markdown(resp.json().get("reply", "(no reply field)")))
    except requests.RequestException as exc:
        return jsonify(error=f"Request failed: {exc}")


if __name__ == "__main__":
    print("[victim_app] serving UI on http://127.0.0.1:5000")
    print(f"[victim_app] will POST prompts to {AI_ENDPOINT} (plain HTTP, no cert checks)")
    app.run(host="127.0.0.1", port=5000, debug=False)
