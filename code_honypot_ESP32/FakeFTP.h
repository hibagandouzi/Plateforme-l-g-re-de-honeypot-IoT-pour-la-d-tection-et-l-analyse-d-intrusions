#ifndef FAKE_FTP_H
#define FAKE_FTP_H

#include <WiFi.h>
#include <WiFiClient.h>

struct FtpEvent {
  String type;     // CONNECT / LOGIN / CMD / DISCONNECT
  String ip;
  String user;
  String password;
  String command;
};

typedef void (*FtpEventCallback)(FtpEvent);
typedef void (*FtpLogCallback)(String type, String msg, String ip);

class FakeFTPServer {
public:
  FakeFTPServer(uint16_t port = 21);
  void begin();
  void onEvent(FtpEventCallback cb);
  void onLog(FtpLogCallback cb);
  void startTask(uint8_t core = 1, uint8_t priority = 1);
  void run();

private:
  uint16_t        _port;
  WiFiServer      _server;
  FtpEventCallback _callback;
  FtpLogCallback   _logCallback;

  void _emit(FtpEvent evt);
  void _log(String type, String msg, String ip);
  void _handleClient(WiFiClient client);
  static void _taskWrapper(void* param);
};

#endif