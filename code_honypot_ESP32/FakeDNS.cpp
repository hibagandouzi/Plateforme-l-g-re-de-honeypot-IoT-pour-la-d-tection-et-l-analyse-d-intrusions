#include "FakeDNS.h"

FakeDNSServer::FakeDNSServer(uint16_t port)
  : _port(port), _callback(nullptr), _logCallback(nullptr) {}

void FakeDNSServer::begin() {
  _udp.begin(_port);
  Serial.println("[FakeDNS] Serveur UDP port "
                 + String(_port));
}

void FakeDNSServer::onEvent(DnsEventCallback cb) { _callback = cb; }
void FakeDNSServer::onLog(DnsLogCallback cb)     { _logCallback = cb; }

void FakeDNSServer::_emit(DnsEvent evt) {
  if (_callback) _callback(evt);
}

void FakeDNSServer::_log(String type, String msg, String ip) {
  if (_logCallback) _logCallback(type, msg, ip);
}

// ── Parser le domaine depuis un paquet DNS ──────────
String FakeDNSServer::_parseDomain(
    uint8_t* buf, int offset, int len) {
  String domain = "";
  int i = offset;
  while (i < len && buf[i] != 0) {
    int labelLen = buf[i++];
    if (labelLen == 0 || i + labelLen > len) break;
    if (domain.length() > 0) domain += ".";
    for (int j = 0; j < labelLen && i < len; j++) {
      domain += (char)buf[i++];
    }
  }
  return domain;
}

// ── Traiter un paquet DNS UDP ───────────────────────
void FakeDNSServer::_handlePacket(
    uint8_t* buf, int len, String ip) {

  if (len < 12) return;

  // Parser l'en-tête DNS
  uint16_t txId    = (buf[0] << 8) | buf[1];
  uint16_t flags   = (buf[2] << 8) | buf[3];
  uint16_t qdCount = (buf[4] << 8) | buf[5];

  // C'est une réponse ? ignorer
  if (flags & 0x8000) return;

  // Parser la question (offset 12)
  String domain = _parseDomain(buf, 12, len);
  if (domain.length() == 0) return;

  // Type de requête (après le nom de domaine)
  // Chercher la fin du nom
  int i = 12;
  while (i < len && buf[i] != 0) {
    i += buf[i] + 1;
  }
  i++; // sauter le 0 final

  uint16_t qtype = 0;
  if (i + 2 <= len) {
    qtype = (buf[i] << 8) | buf[i+1];
  }

  String qtypeStr = "A";
  if (qtype == 28) qtypeStr = "AAAA";
  if (qtype == 15) qtypeStr = "MX";
  if (qtype == 16) qtypeStr = "TXT";
  if (qtype == 2)  qtypeStr = "NS";

  Serial.println("[FakeDNS] Query [" + ip + "]: "
                 + domain + " (" + qtypeStr + ")");

  // ── Détecter requêtes suspectes ──────────────────
  String domainLower = domain;
  domainLower.toLowerCase();

  String attackType = "DNS_QUERY";
  if (domainLower.indexOf("evil") >= 0  ||
      domainLower.indexOf("malware") >= 0 ||
      domainLower.indexOf("botnet") >= 0 ||
      domainLower.indexOf("c2") >= 0    ||
      domainLower.indexOf("rat") >= 0) {
    attackType = "DNS_EXPLOIT";
  } else if (domain.length() > 50) {
    // Long domaine = probable DNS tunneling
    attackType = "DNS_TUNNELING";
  }

  String logMsg = "query=" + domain
                + " type=" + qtypeStr;
  _log("DNS", logMsg, ip);

  DnsEvent evt;
  evt.type      = attackType;
  evt.ip        = ip;
  evt.domain    = domain;
  evt.queryType = qtypeStr;
  _emit(evt);

  // ── Construire réponse DNS NXDOMAIN ─────────────
  // (domaine inexistant — honeypot ne résout rien)
  uint8_t resp[512];
  memset(resp, 0, sizeof(resp));

  // En-tête
  resp[0] = buf[0]; resp[1] = buf[1]; // txId
  resp[2] = 0x81;   resp[3] = 0x83;   // flags: réponse + NXDOMAIN
  resp[4] = 0;      resp[5] = 1;      // qdCount
  resp[6] = 0;      resp[7] = 0;      // anCount
  resp[8] = 0;      resp[9] = 0;      // nsCount
  resp[10] = 0;     resp[11] = 0;     // arCount

  // Copier la question
  int qLen = min(len - 12, 500 - 12);
  memcpy(resp + 12, buf + 12, qLen);

  _udp.beginPacket(_udp.remoteIP(), _udp.remotePort());
  _udp.write(resp, 12 + qLen);
  _udp.endPacket();
}

void FakeDNSServer::run() {
  uint8_t buf[512];
  while (true) {
    int len = _udp.parsePacket();
    if (len > 0) {
      String ip = _udp.remoteIP().toString();
      len = _udp.read(buf, sizeof(buf));
      if (len > 0) _handlePacket(buf, len, ip);
    }
    vTaskDelay(10 / portTICK_PERIOD_MS);
  }
}

void FakeDNSServer::_taskWrapper(void* param) {
  ((FakeDNSServer*)param)->run();
}

void FakeDNSServer::startTask(uint8_t core, uint8_t priority) {
  xTaskCreatePinnedToCore(
    _taskWrapper, "FakeDNS", 6000,
    this, priority, NULL, core);
  Serial.println("[FakeDNS] Tâche core " + String(core));
}