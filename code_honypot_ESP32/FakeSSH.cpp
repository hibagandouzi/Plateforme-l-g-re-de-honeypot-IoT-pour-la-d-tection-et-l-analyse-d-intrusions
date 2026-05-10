#include "FakeSSH.h"

FakeSSHServer::FakeSSHServer(uint16_t port)
  : _port(port), _server(port),
    _callback(nullptr), _logCallback(nullptr) {}

void FakeSSHServer::begin() {
  _server.begin();
  _server.setNoDelay(true);
  Serial.println("[FakeSSH] Serveur port " + String(_port));
}

void FakeSSHServer::onEvent(SshEventCallback cb) { _callback = cb; }
void FakeSSHServer::onLog(SshLogCallback cb)     { _logCallback = cb; }

void FakeSSHServer::_emit(SshEvent evt) {
  if (_callback) _callback(evt);
}

void FakeSSHServer::_log(String type, String msg, String ip) {
  if (_logCallback) _logCallback(type, msg, ip);
}

void FakeSSHServer::_handleClient(WiFiClient client) {
  String ip   = client.remoteIP().toString();
  String user = "";
  String pass = "";
  bool   authenticated = false;
  int    loginAttempts = 0;

  Serial.println("[FakeSSH] Connexion: " + ip);
  _log("SSH", "SSH_CONNECT", ip);

  delay(200);
 const char* banners[] = {
  "SSH-2.0-OpenSSH_7.4",
  "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
  "SSH-2.0-dropbear_2019.78"
};

client.println(banners[random(0, 3)]);
delay(random(100, 500));

  unsigned long timeout = millis();
  int step = 0; // 0=user 1=pass 2=shell

  while (client.connected() && millis() - timeout < 60000) {
    if (client.available()) {
      String line = client.readStringUntil('\n');
      line.trim();
      if (line.length() == 0) continue;

      if (step == 0) {
        // ── Capture username ──────────────────────
        user = line;
        _log("SSH", "SSH_USER=" + user, ip);
        client.print("Password: ");
        step = 1;

      } else if (step == 1) {
        // ── Capture password ──────────────────────
        pass = line;
        loginAttempts++;

        String logMsg = "user=" + user + "&pass=" + pass;
        _log("SSH", logMsg, ip);

        SshEvent evt;
        evt.type     = "LOGIN";
        evt.ip       = ip;
        evt.user     = user;
        evt.password = pass;
        _emit(evt);

        // Toujours refuser après délai réaliste
        delay(1500);
        client.println("\r\nPermission denied, "
                       "please try again.");

        if (loginAttempts >= 3) {
          // Simuler déconnexion après 3 tentatives
          client.println("Too many authentication "
                         "failures for " + user);
          _log("SSH", "SSH_AUTH_FAILED attempts="
               + String(loginAttempts), ip);
          client.stop();
          return;
        }

        client.print("\r\nlogin: ");
        step = 0;

      } else if (step == 2) {
        // ── Capture commandes shell ───────────────
        String cmd = line;
        _log("SSH", "SSH_CMD=" + cmd, ip);

        SshEvent cmdEvt;
        cmdEvt.type    = "CMD";
        cmdEvt.ip      = ip;
        cmdEvt.command = cmd;
        _emit(cmdEvt);

        // Répondre de façon réaliste
        if (cmd == "whoami") {
          client.println("root");
        } else if (cmd == "id") {
          client.println("uid=0(root) gid=0(root) "
                         "groups=0(root)");
        } else if (cmd == "uname -a") {
          client.println("Linux iotdevice 5.15.0 #1 "
                         "SMP armv7l GNU/Linux");
        } else if (cmd == "ls" || cmd == "ls -la") {
          client.println("total 0");
          client.println("drwxr-xr-x 2 root root 40 "
                         "Jan 1 00:00 .");
        } else if (cmd.startsWith("wget") ||
                   cmd.startsWith("curl") ||
                   cmd.startsWith("chmod") ||
                   cmd.startsWith("bash") ||
                   cmd == "reboot" ||
                   cmd.startsWith("rm")) {
          // Commandes dangereuses — logger comme exploit
          _log("SSH_EXPLOIT", "EXPLOIT cmd=" + cmd, ip);
          client.println("bash: " + cmd.substring(0,
            cmd.indexOf(' ') > 0 ?
            cmd.indexOf(' ') : cmd.length()) +
            ": Permission denied");
        } else if (cmd == "exit" || cmd == "logout") {
          client.println("logout");
          client.stop();
          return;
        } else {
          client.println("bash: " + cmd + ": "
                         "command not found");
        }
        client.print("root@iotdevice:~# ");
      }

      timeout = millis();
    }
    vTaskDelay(10 / portTICK_PERIOD_MS);
  }

  client.stop();
  Serial.println("[FakeSSH] Déconnecté: " + ip);
}

void FakeSSHServer::run() {
  while (true) {
    WiFiClient client = _server.available();
    if (client) _handleClient(client);
    vTaskDelay(50 / portTICK_PERIOD_MS);
  }
}

void FakeSSHServer::_taskWrapper(void* param) {
  ((FakeSSHServer*)param)->run();
}

void FakeSSHServer::startTask(uint8_t core, uint8_t priority) {
  xTaskCreatePinnedToCore(
    _taskWrapper, "FakeSSH", 8000,
    this, priority, NULL, core);
  Serial.println("[FakeSSH] Tâche core " + String(core));
}