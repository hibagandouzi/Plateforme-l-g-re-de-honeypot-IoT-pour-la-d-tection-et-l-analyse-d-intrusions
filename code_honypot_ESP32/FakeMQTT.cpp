#include "FakeMQTT.h"

// ════════════════════════════════════════════════════
//  CONSTRUCTEUR
// ════════════════════════════════════════════════════
FakeMQTTServer::FakeMQTTServer(uint16_t port)
  : _port(port), _server(port), _callback(nullptr), _logCallback(nullptr) {}

// ════════════════════════════════════════════════════
//  BEGIN
// ════════════════════════════════════════════════════
void FakeMQTTServer::begin() {
  _server.begin();
  _server.setNoDelay(true);
  Serial.println("[FakeMQTT] Serveur port " + String(_port));
}

// ════════════════════════════════════════════════════
//  CALLBACKS
// ════════════════════════════════════════════════════
void FakeMQTTServer::onEvent(MqttEventCallback cb) {
  _callback = cb;
}

// ✅ Enregistrer addLog depuis le .ino
void FakeMQTTServer::onLog(MqttLogCallback cb) {
  _logCallback = cb;
}

void FakeMQTTServer::_emit(MqttEvent evt) {
  if (_callback) _callback(evt);
}

// ✅ Appeler addLog sans le connaître directement
void FakeMQTTServer::_log(String type, String msg, String ip) {
  if (_logCallback) _logCallback(type, msg, ip);
}

// ════════════════════════════════════════════════════
//  HELPERS
// ════════════════════════════════════════════════════
bool FakeMQTTServer::_readLength(WiFiClient& c, int& len) {
  len = 0;
  int mult = 1;
  for (int i = 0; i < 4; i++) {
    unsigned long t = millis();
    while (!c.available() && millis() - t < 1000) delay(1);
    if (!c.available()) return false;
    byte b = c.read();
    len += (b & 0x7F) * mult;
    mult *= 128;
    if (!(b & 0x80)) return true;
  }
  return false;
}

bool FakeMQTTServer::_readBuf(WiFiClient& c, byte* buf, int len) {
  int n = 0;
  unsigned long t = millis();
  while (n < len && millis() - t < 2000) {
    if (c.available()) buf[n++] = c.read();
  }
  return n == len;
}

// ════════════════════════════════════════════════════
//  SEND
// ════════════════════════════════════════════════════
void FakeMQTTServer::_sendConnack(WiFiClient& c) {
  byte b[] = {0x20, 0x02, 0x00, 0x00};
  c.write(b, 4);
}

void FakeMQTTServer::_sendPingresp(WiFiClient& c) {
  byte b[] = {0xD0, 0x00};
  c.write(b, 2);
}

void FakeMQTTServer::_sendSuback(WiFiClient& c, byte p0, byte p1) {
  byte b[] = {0x90, 0x03, p0, p1, 0x00};
  c.write(b, 5);
}

// ════════════════════════════════════════════════════
//  HANDLE CONNECT
// ════════════════════════════════════════════════════
void FakeMQTTServer::_handleConnect(WiFiClient& c, String ip) {
  int len = 0;
  if (!_readLength(c, len)) return;
  byte buf[256] = {0};
  _readBuf(c, buf, min(len, 255));

  int protoLen = (buf[0] << 8) | buf[1];
  int idx = 2 + protoLen + 1 + 1 + 2;

  if (idx + 2 > 255) { _sendConnack(c); return; }
  int cidLen = (buf[idx] << 8) | buf[idx+1]; idx += 2;
  String clientId = "";
  for (int i = 0; i < cidLen && i < 32 && idx+i < 255; i++)
    clientId += (char)buf[idx + i];

  Serial.println("[FakeMQTT] CONNECT ip=" + ip + " id=" + clientId);

  // ✅ Logger via callback
  _log("MQTT", "CONNECT clientId=" + clientId, ip);

  MqttEvent evt;
  evt.type     = "CONNECT";
  evt.ip       = ip;
  evt.clientId = clientId;
  _emit(evt);

  _sendConnack(c);
}

// ════════════════════════════════════════════════════
//  HANDLE PUBLISH
// ════════════════════════════════════════════════════
void FakeMQTTServer::_handlePublish(WiFiClient& c, byte header, String ip) {
  int len = 0;
  if (!_readLength(c, len)) return;
  byte buf[256] = {0};
  _readBuf(c, buf, min(len, 255));

  int idx = 0;
  int topicLen = (buf[idx] << 8) | buf[idx+1]; idx += 2;
  String topic = "";
  for (int i = 0; i < topicLen && i < 64; i++)
    topic += (char)buf[idx + i];
  idx += topicLen;

  byte qos = (header >> 1) & 0x03;
  if (qos > 0) idx += 2;

  String payload = "";
  for (int i = idx; i < min(len, 255); i++)
    if (buf[i] >= 32 && buf[i] < 127) payload += (char)buf[i];

  Serial.println("[FakeMQTT] PUBLISH topic=" + topic + " msg=" + payload);

  // ✅ Logger via callback
  _log("MQTT", "topic=" + topic + " msg=" + payload, ip);

  MqttEvent evt;
  evt.type    = "PUBLISH";
  evt.ip      = ip;
  evt.topic   = topic;
  evt.payload = payload;
  _emit(evt);
}

// ════════════════════════════════════════════════════
//  HANDLE SUBSCRIBE
// ════════════════════════════════════════════════════
void FakeMQTTServer::_handleSubscribe(WiFiClient& c, String ip) {
  int len = 0;
  if (!_readLength(c, len)) return;
  byte buf[256] = {0};
  _readBuf(c, buf, min(len, 255));

  byte p0 = buf[0], p1 = buf[1];
  int idx = 2;
  int tLen = (buf[idx] << 8) | buf[idx+1]; idx += 2;
  String topic = "";
  for (int i = 0; i < tLen && i < 64; i++)
    topic += (char)buf[idx + i];

  Serial.println("[FakeMQTT] SUBSCRIBE topic=" + topic);

  // ✅ Logger via callback
  _log("MQTT", "SUBSCRIBE topic=" + topic, ip);

  MqttEvent evt;
  evt.type  = "SUBSCRIBE";
  evt.ip    = ip;
  evt.topic = topic;
  _emit(evt);

  _sendSuback(c, p0, p1);
}

// ════════════════════════════════════════════════════
//  RUN
// ════════════════════════════════════════════════════
void FakeMQTTServer::run() {
  while (true) {
    WiFiClient client = _server.available();

    if (client) {
      String ip = client.remoteIP().toString();
      Serial.println("[FakeMQTT] Connexion: " + ip);

      // Attendre le premier byte
      unsigned long t = millis();
      while (!client.available() && millis() - t < 3000) {
        vTaskDelay(10 / portTICK_PERIOD_MS);
      }

      // Pas de données = nmap scan
      if (!client.available()) {
        Serial.println("[FakeMQTT] Scan: " + ip);
        _log("MQTT", "PORT_SCAN detected", ip);
        client.print("MQTT Broker v3.1.1\r\n");
        delay(500);
        client.stop();
        vTaskDelay(50 / portTICK_PERIOD_MS);
        continue;
      }

      unsigned long timeout = millis();

      while (client.connected() && millis() - timeout < 60000) {
        if (client.available()) {
          byte header  = client.read();
          byte msgType = (header >> 4) & 0x0F;
          int  len     = 0;

          switch (msgType) {
            case 1:  _handleConnect(client, ip);         break;
            case 3:  _handlePublish(client, header, ip); break;
            case 8:  _handleSubscribe(client, ip);       break;
            case 12:
              _readLength(client, len);
              _sendPingresp(client);
              break;
            case 14:
              Serial.println("[FakeMQTT] DISCONNECT: " + ip);
              _log("MQTT", "DISCONNECT", ip);
              client.stop();
              break;
            default:
              while (client.available()) client.read();
              break;
          }
          timeout = millis();
        }
        vTaskDelay(10 / portTICK_PERIOD_MS);
      }

      client.stop();
      Serial.println("[FakeMQTT] Déconnecté: " + ip);
    }
    vTaskDelay(50 / portTICK_PERIOD_MS);
  }
}

// ════════════════════════════════════════════════════
//  FREERTOS
// ════════════════════════════════════════════════════
void FakeMQTTServer::_taskWrapper(void* param) {
  ((FakeMQTTServer*)param)->run();
}

void FakeMQTTServer::startTask(uint8_t core, uint8_t priority) {
  xTaskCreatePinnedToCore(_taskWrapper, "FakeMQTT", 8000, this, priority, NULL, core);
  Serial.println("[FakeMQTT] Tâche core " + String(core));
}