#ifndef HONEYPOT_PAGE_H
#define HONEYPOT_PAGE_H

const char HONEYPOT_HTML[] PROGMEM = R"rawhtml(
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>IP Camera - Live View</title>
<style>
* { margin:0; padding:0; box-sizing:border-box; }
body {
  background: #1a1a1a;
  font-family: Arial, sans-serif;
  color: #ccc;
}

/* ── HEADER ── */
.header {
  background: #111;
  padding: 10px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 2px solid #333;
}
.header .logo {
  color: #fff;
  font-size: 18px;
  font-weight: bold;
  letter-spacing: 2px;
}
.header .logo span { color: #e74c3c; }
.header .status {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}
.dot {
  width: 10px; height: 10px;
  border-radius: 50%;
  background: #2ecc71;
  box-shadow: 0 0 8px #2ecc71;
  animation: blink 1s infinite;
}
@keyframes blink { 0%,100%{opacity:1} 50%{opacity:0.3} }

/* ── MAIN ── */
.main {
  display: grid;
  grid-template-columns: 1fr 280px;
  height: calc(100vh - 50px);
}

/* ── CAMERA FEED ── */
.camera-area {
  position: relative;
  background: #000;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
}
.cam-overlay {
  position: absolute;
  inset: 0;
  background:
    linear-gradient(rgba(0,255,0,0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,255,0,0.03) 1px, transparent 1px);
  background-size: 20px 20px;
  pointer-events: none;
}
.cam-info {
  position: absolute;
  top: 10px; left: 10px;
  font-family: monospace;
  font-size: 11px;
  color: rgba(255,255,255,0.7);
}
.cam-info div { margin-bottom: 3px; }
.cam-rec {
  position: absolute;
  top: 10px; right: 10px;
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: bold;
  color: #e74c3c;
}
.cam-rec-dot {
  width: 10px; height: 10px;
  background: #e74c3c;
  border-radius: 50%;
  animation: blink 0.8s infinite;
}
.no-signal {
  text-align: center;
  color: #555;
}
.no-signal .icon { font-size: 60px; margin-bottom: 10px; }
.no-signal p { font-size: 14px; }

/* ── SIDE PANEL ── */
.side {
  background: #111;
  border-left: 1px solid #333;
  display: flex;
  flex-direction: column;
}
.side-section {
  border-bottom: 1px solid #222;
  padding: 14px;
}
.side-title {
  font-size: 11px;
  letter-spacing: 2px;
  color: #666;
  text-transform: uppercase;
  margin-bottom: 12px;
}

/* ── LOGIN FORM ── */
.login-form input {
  width: 100%;
  background: #1a1a1a;
  border: 1px solid #333;
  color: #fff;
  padding: 9px 12px;
  border-radius: 4px;
  font-size: 13px;
  margin-bottom: 10px;
  outline: none;
}
.login-form input:focus { border-color: #e74c3c; }
.login-form input::placeholder { color: #555; }
.login-btn {
  width: 100%;
  background: #e74c3c;
  color: #fff;
  border: none;
  padding: 10px;
  border-radius: 4px;
  font-size: 14px;
  font-weight: bold;
  cursor: pointer;
  letter-spacing: 1px;
  transition: background 0.2s;
}
.login-btn:hover { background: #c0392b; }

/* ── DEVICE INFO ── */
.info-row {
  display: flex;
  justify-content: space-between;
  font-size: 12px;
  margin-bottom: 8px;
}
.info-row .label { color: #666; }
.info-row .value { color: #aaa; font-family: monospace; }

/* ── CHANNELS ── */
.channel-list { display: flex; flex-direction: column; gap: 6px; }
.channel {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  background: #1a1a1a;
  border-radius: 4px;
  border: 1px solid #222;
  cursor: pointer;
  font-size: 12px;
  transition: border-color 0.2s;
}
.channel:hover  { border-color: #444; }
.channel.active { border-color: #e74c3c; }
.ch-dot {
  width: 8px; height: 8px;
  border-radius: 50%;
}
.ch-dot.online  { background: #2ecc71; }
.ch-dot.offline { background: #555; }
.ch-name   { flex: 1; color: #aaa; }
.ch-status { font-size: 10px; color: #555; }
.ch-status.online { color: #2ecc71; }

/* ── ERROR MSG ── */
.error-msg {
  background: rgba(231,76,60,0.15);
  border: 1px solid rgba(231,76,60,0.4);
  color: #e74c3c;
  padding: 8px 12px;
  border-radius: 4px;
  font-size: 12px;
  margin-top: 8px;
  display: none;
}
</style>
</head>
<body>

<!-- HEADER -->
<div class="header">
  <div class="logo">HIKVISION <span>NVR</span></div>
  <div class="status">
    <div class="dot"></div>
    <span>System Online</span>
    &nbsp;|&nbsp;
    <span id="clock">--:--:--</span>
  </div>
</div>

<!-- MAIN -->
<div class="main">

  <!-- CAMERA FEED -->
  <div class="camera-area">
    <div class="no-signal">
      <div class="icon">&#128247;</div>
      <p>CH1 — Authenticating...</p>
      <p style="font-size:11px;margin-top:6px;color:#444">
        Please login to view live feed
      </p>
    </div>
    <div class="cam-overlay"></div>
    <div class="cam-info">
      <div>CH1 — Entrance</div>
      <div id="cam-time">2026-03-21 00:00:00</div>
      <div>1080P &bull; H.264</div>
    </div>
    <div class="cam-rec">
      <div class="cam-rec-dot"></div> REC
    </div>
  </div>

  <!-- SIDE PANEL -->
  <div class="side">

    <!-- LOGIN -->
    <div class="side-section">
      <div class="side-title">&#128274; Authentication</div>
      <div class="login-form">
        <input type="text"     id="user" placeholder="Username" autocomplete="off">
        <input type="password" id="pass" placeholder="Password">
        <button class="login-btn" onclick="doLogin()">LOGIN</button>
        <div class="error-msg" id="err">Invalid credentials. Access denied.</div>
      </div>
    </div>

    <!-- DEVICE INFO -->
    <div class="side-section">
      <div class="side-title">&#128203; Device Info</div>
      <div class="info-row">
        <span class="label">Model</span>
        <span class="value">DS-7608NI-K2</span>
      </div>
      <div class="info-row">
        <span class="label">Firmware</span>
        <span class="value">V4.31.100</span>
      </div>
      <div class="info-row">
        <span class="label">IP Address</span>
        <span class="value">192.168.69.217</span>
      </div>
      <div class="info-row">
        <span class="label">MAC</span>
        <span class="value">08:B6:1F:37:B9</span>
      </div>
      <div class="info-row">
        <span class="label">Channels</span>
        <span class="value">8 CH</span>
      </div>
    </div>

    <!-- CHANNELS -->
    <div class="side-section">
      <div class="side-title">&#128225; Channels</div>
      <div class="channel-list">
        <div class="channel active">
          <div class="ch-dot online"></div>
          <span class="ch-name">CH1 — Entrance</span>
          <span class="ch-status online">LIVE</span>
        </div>
        <div class="channel">
          <div class="ch-dot online"></div>
          <span class="ch-name">CH2 — Parking</span>
          <span class="ch-status online">LIVE</span>
        </div>
        <div class="channel">
          <div class="ch-dot online"></div>
          <span class="ch-name">CH3 — Office</span>
          <span class="ch-status online">LIVE</span>
        </div>
        <div class="channel">
          <div class="ch-dot offline"></div>
          <span class="ch-name">CH4 — Storage</span>
          <span class="ch-status">OFFLINE</span>
        </div>
      </div>
    </div>

  </div>
</div>

<script>
function updateClock() {
  const now  = new Date();
  const time = now.toLocaleTimeString('fr-FR', {hour12:false});
  const date = now.toISOString().slice(0,10);
  document.getElementById('clock').textContent    = time;
  document.getElementById('cam-time').textContent = date + ' ' + time;
}
setInterval(updateClock, 1000);
updateClock();

function doLogin() {
  const user = document.getElementById('user').value;
  const pass = document.getElementById('pass').value;
  if (!user || !pass) { showError("Please enter username and password."); return; }
  fetch('/login', {
    method: 'POST',
    headers: {'Content-Type':'application/x-www-form-urlencoded'},
    body: 'user=' + encodeURIComponent(user) + '&pass=' + encodeURIComponent(pass)
  })
  .then(() => {
    showError("Invalid credentials. Access denied.");
    document.getElementById('pass').value = '';
  })
  .catch(() => showError("Connection error."));
}

function showError(msg) {
  const e = document.getElementById('err');
  e.textContent  = msg;
  e.style.display = 'block';
  setTimeout(() => e.style.display = 'none', 3000);
}

document.addEventListener('keydown', e => {
  if (e.key === 'Enter') doLogin();
});
</script>
</body>
</html>
)rawhtml";

#endif