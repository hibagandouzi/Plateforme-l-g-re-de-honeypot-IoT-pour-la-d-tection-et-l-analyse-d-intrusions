#ifndef FAKE_MQTT_H
#define FAKE_MQTT_H

#include <WiFi.h>
#include <WiFiClient.h>

// ── Structure événement capturé ───────────────────────
struct MqttEvent {
  String type;
  String ip;
  String clientId;
  String topic;
  String payload;
};

// ── Types callbacks ───────────────────────────────────
typedef void (*MqttEventCallback)(MqttEvent);
typedef void (*MqttLogCallback)(String type, String msg, String ip);

// ════════════════════════════════════════════════════
//  CLASS FakeMQTTServer
// ════════════════════════════════════════════════════
class FakeMQTTServer {
public:
  FakeMQTTServer(uint16_t port = 1883);
  void begin();
  void onEvent(MqttEventCallback cb);
  void onLog(MqttLogCallback cb);       // ✅ callback pour addLog
  void startTask(uint8_t core = 1, uint8_t priority = 2);
  void run();

private:
  uint16_t          _port;
  WiFiServer        _server;
  MqttEventCallback _callback;
  MqttLogCallback   _logCallback;       // ✅ stocke addLog

  bool _readLength(WiFiClient& c, int& len);
  bool _readBuf(WiFiClient& c, byte* buf, int len);
  void _emit(MqttEvent evt);
  void _log(String type, String msg, String ip); // ✅ appelle addLog

  void _handleConnect(WiFiClient& c, String ip);
  void _handlePublish(WiFiClient& c, byte header, String ip);
  void _handleSubscribe(WiFiClient& c, String ip);
  void _handlePingReq(WiFiClient& c);
  void _handleDisconnect(WiFiClient& c, String ip);

  void _sendConnack(WiFiClient& c);
  void _sendPingresp(WiFiClient& c);
  void _sendSuback(WiFiClient& c, byte p0, byte p1);

  static void _taskWrapper(void* param);
};

#endif