#ifndef FAKE_DNS_H
#define FAKE_DNS_H

#include <WiFi.h>
#include <WiFiUdp.h>

struct DnsEvent {
  String type;    // QUERY / EXPLOIT
  String ip;
  String domain;
  String queryType;
};

typedef void (*DnsEventCallback)(DnsEvent);
typedef void (*DnsLogCallback)(String type, String msg, String ip);

class FakeDNSServer {
public:
  FakeDNSServer(uint16_t port = 53);
  void begin();
  void onEvent(DnsEventCallback cb);
  void onLog(DnsLogCallback cb);
  void startTask(uint8_t core = 0, uint8_t priority = 1);
  void run();

private:
  uint16_t       _port;
  WiFiUDP        _udp;
  DnsEventCallback _callback;
  DnsLogCallback   _logCallback;

  void   _emit(DnsEvent evt);
  void   _log(String type, String msg, String ip);
  String _parseDomain(uint8_t* buf, int offset, int len);
  void   _handlePacket(uint8_t* buf, int len, String ip);
  static void _taskWrapper(void* param);
};

#endif