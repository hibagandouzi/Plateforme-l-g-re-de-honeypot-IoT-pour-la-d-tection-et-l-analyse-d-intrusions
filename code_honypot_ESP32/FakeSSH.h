#ifndef FAKE_SSH_H
#define FAKE_SSH_H

#include <WiFi.h>
#include <WiFiClient.h>

struct SshEvent {
  String type;     // CONNECT / LOGIN / CMD / DISCONNECT
  String ip;
  String user;
  String password;
  String command;
};

typedef void (*SshEventCallback)(SshEvent);
typedef void (*SshLogCallback)(String type, String msg, String ip);

class FakeSSHServer {
public:
  FakeSSHServer(uint16_t port = 22);
  void begin();
  void onEvent(SshEventCallback cb);
  void onLog(SshLogCallback cb);
  void startTask(uint8_t core = 1, uint8_t priority = 1);
  void run();

private:
  uint16_t       _port;
  WiFiServer     _server;
  SshEventCallback _callback;
  SshLogCallback   _logCallback;

  void _emit(SshEvent evt);
  void _log(String type, String msg, String ip);
  void _handleClient(WiFiClient client);
  static void _taskWrapper(void* param);
};

#endif