#include "FakeFTP.h"

FakeFTPServer::FakeFTPServer(uint16_t port)
  : _port(port), _server(port),
    _callback(nullptr), _logCallback(nullptr) {}

void FakeFTPServer::begin() {
  _server.begin();
  _server.setNoDelay(true);
  Serial.println("[FakeFTP] Serveur port " + String(_port));
}

void FakeFTPServer::onEvent(FtpEventCallback cb) { _callback = cb; }
void FakeFTPServer::onLog(FtpLogCallback cb)     { _logCallback = cb; }

void FakeFTPServer::_emit(FtpEvent evt) {
  if (_callback) _callback(evt);
}

void FakeFTPServer::_log(String type, String msg, String ip) {
  if (_logCallback) _logCallback(type, msg, ip);
}

void FakeFTPServer::_handleClient(WiFiClient client) {
  String ip   = client.remoteIP().toString();
  String user = "";
  String pass = "";

  Serial.println("[FakeFTP] Connexion: " + ip);
  _log("FTP", "FTP_CONNECT", ip);

  // ── Bannière FTP réaliste ────────────────────────
  client.println("220 vsftpd 3.0.3 FTP server ready.");

  unsigned long timeout = millis();
  String lastCmd = "";

  while (client.connected() && millis() - timeout < 30000) {
    if (client.available()) {
      String line = client.readStringUntil('\n');
      line.trim();
      if (line.length() == 0) continue;

      String cmd = line;
      String arg = "";

      // Séparer commande et argument
      int space = line.indexOf(' ');
      if (space > 0) {
        cmd = line.substring(0, space);
        arg = line.substring(space + 1);
      }
      cmd.toUpperCase();

      Serial.println("[FakeFTP] CMD [" + ip + "]: " + line);

      // ── Traiter les commandes FTP ───────────────
      if (cmd == "USER") {
        user = arg;
        _log("FTP", "USER=" + user, ip);
        client.println("331 Password required for " + user);

      } else if (cmd == "PASS") {
        pass = arg;
        String logMsg = "user=" + user + "&pass=" + pass;
        _log("FTP", logMsg, ip);

        FtpEvent evt;
        evt.type     = "LOGIN";
        evt.ip       = ip;
        evt.user     = user;
        evt.password = pass;
        _emit(evt);

        // Toujours refuser — c'est un honeypot !
        client.println("530 Login incorrect.");

      } else if (cmd == "SYST") {
        client.println("215 UNIX Type: L8");

      } else if (cmd == "FEAT") {
        client.println("211-Features:");
        client.println(" UTF8");
        client.println(" PASV");
        client.println("211 End");

      } else if (cmd == "PWD") {
        client.println("257 \"/\" is current directory");
        _log("FTP", "CMD=PWD", ip);

      } else if (cmd == "LIST" || cmd == "NLST") {
        client.println("425 Can't open data connection.");
        _log("FTP", "CMD=" + cmd, ip);

      } else if (cmd == "RETR") {
        client.println("550 Failed to open file.");
        _log("FTP", "CMD=RETR file=" + arg, ip);

      } else if (cmd == "STOR") {
        client.println("550 Permission denied.");
        _log("FTP", "CMD=STOR file=" + arg, ip);

      } else if (cmd == "QUIT") {
        client.println("221 Goodbye.");
        _log("FTP", "FTP_DISCONNECT", ip);
        client.stop();
        return;

      } else if (cmd == "PASV") {
        client.println("227 Entering Passive Mode (0,0,0,0,0,0).");

      } else {
        // Commande inconnue — logger comme exploit
        _log("FTP", "UNKNOWN_CMD=" + line, ip);
        client.println("500 Unknown command.");
      }

      timeout = millis();
    }
    vTaskDelay(10 / portTICK_PERIOD_MS);
  }

  client.stop();
  Serial.println("[FakeFTP] Déconnecté: " + ip);
}

void FakeFTPServer::run() {
  while (true) {
    WiFiClient client = _server.available();
    if (client) _handleClient(client);
    vTaskDelay(50 / portTICK_PERIOD_MS);
  }
}

void FakeFTPServer::_taskWrapper(void* param) {
  ((FakeFTPServer*)param)->run();
}

void FakeFTPServer::startTask(uint8_t core, uint8_t priority) {
  xTaskCreatePinnedToCore(
    _taskWrapper, "FakeFTP", 8000,
    this, priority, NULL, core);
  Serial.println("[FakeFTP] Tâche core " + String(core));
}