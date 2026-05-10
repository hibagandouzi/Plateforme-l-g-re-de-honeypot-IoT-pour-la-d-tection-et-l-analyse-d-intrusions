#include <WiFi.h>
#include <WebServer.h>
#include <WiFiClient.h>
#include <HTTPClient.h>
#include <mbedtls/md.h>
#include <map>
#include <vector>
#include "FakeMQTT.h"
#include "FakeFTP.h"
#include "FakeDNS.h"
#include "HoneypotPage.h"
#include <time.h>

// ══════════════════════════════════════════════════════
// ── CONFIGURATION ─────────────────────────────────────
// ══════════════════════════════════════════════════════
const char* ssid       = "Galaxy A22";
const char* password   = "houbaa123456789";
const char* serverName = "http://192.168.69.108:5000/log";

const char* ntpServer = "pool.ntp.org";
const long  gmtOffset_sec = 3600;     
const int   daylightOffset_sec = 0;

// 🔐 CLÉ SECRÈTE (doit être identique au serveur Flask)
const char* SECRET_KEY = "VotreCleSuperSecrete2024!@#";

// ── Serveurs ──────────────────────────────────────────
WebServer      server(80);
WiFiServer     telnetServer(23);
FakeMQTTServer fakeMqtt(1883);
FakeFTPServer  fakeFTP(21);
FakeDNSServer  fakeDNS(53);

// ── Queue ─────────────────────────────────────────────
QueueHandle_t logQueue;

struct LogEntry {
  char type[24];
  char msg[220];
  char ip[20];
};

// ══════════════════════════════════════════════════════
// ── DoS/DDoS DETECTION AVEC BLOCAGE ───────────────────
// ══════════════════════════════════════════════════════

struct IPActivity {
  unsigned long lastSeen;
  uint16_t requestCount;
  bool isBlocked;
  unsigned long blockUntil;
};

std::map<String, IPActivity> ipTracker;
const uint16_t DOS_THRESHOLD = 10;      // 10 requêtes = ALERTE
const uint16_t BLOCK_THRESHOLD = 15;    // 15 requêtes = BLOCAGE
const unsigned long WINDOW_MS = 10000;  // Fenêtre de 10 secondes
const unsigned long BLOCK_DURATION_MS = 30000; // Blocage de 30 secondes

// ══════════════════════════════════════════════════════
// ── FONCTION DE VÉRIFICATION DE BLOCAGE ───────────────
// ══════════════════════════════════════════════════════

/**
 
 * 
 * @param ip Adresse IP à vérifier
 * @return true si l'IP est bloquée, false sinon
 */
bool isIPBlocked(String ip) {
  auto it = ipTracker.find(ip);
  if (it != ipTracker.end() && it->second.isBlocked) {
    unsigned long now = millis();
    // Vérifier si le blocage est encore actif
    if (now < it->second.blockUntil) {
      return true; // IP encore bloquée
    }
  }
  return false; // IP non bloquée
}

/**
 
 * 
 * @param ip Adresse IP à vérifier
 * @return true si l'IP vient d'être bloquée, false sinon
 */
bool checkAndBlock(String ip) {
  unsigned long now = millis();
  
  
  for (auto it = ipTracker.begin(); it != ipTracker.end(); ) {
    String ip = it->first; // ✅ ici
    if (now - it->second.lastSeen > 60000 && !it->second.isBlocked) {
      it = ipTracker.erase(it);
    } else {
      ++it;
    }
  }
  
  
  IPActivity& activity = ipTracker[ip];
  
  
  if (activity.isBlocked) {
    return true; // Déjà bloquée
  }
  
  // Compter la requête
  if (activity.lastSeen == 0 || (now - activity.lastSeen) > WINDOW_MS) {
    // Nouvelle fenêtre
    activity.requestCount = 1;
    activity.lastSeen = now;
  } else {
    // Incrémenter dans la fenêtre
    activity.requestCount++;
    activity.lastSeen = now;
  }
  
  // Debug
  Serial.printf("📊 %s - Count: %d\n", ip.c_str(), activity.requestCount);
  
  // Vérifier si seuil de blocage atteint
  if (activity.requestCount >= BLOCK_THRESHOLD) {
    // BLOCAGE IMMÉDIAT
    activity.isBlocked = true;
    activity.blockUntil = now + BLOCK_DURATION_MS;
    addLog("DOS_BLOCKED", 
           "BLOCKED: " + String(activity.requestCount) + " requests in 10s", 
           ip);
    Serial.printf("🚫🔒 BLOCKED %s - %d requests\n", ip.c_str(), activity.requestCount);
    return true;
  }
  
  // Alerte DoS (pas encore bloqué)
  if (activity.requestCount >= DOS_THRESHOLD) {
    addLog("DOS_ATTACK", 
           "WARNING: " + String(activity.requestCount) + " requests in 10s", 
           ip);
    Serial.printf("⚠️ DOS WARNING %s: %d requests\n", ip.c_str(), activity.requestCount);
  }
  
  return false;
}

// ══════════════════════════════════════════════════════
// ── HMAC-SHA256 SIGNATURE ─────────────────────────────
// ══════════════════════════════════════════════════════

/**
 * Calcule la signature HMAC-SHA256 d'un message.
 * 
 * @param message Message à signer
 * @param key Clé secrète
 * @return Signature HMAC en hexadécimal
 */
String calculateHMAC(String message, const char* key) {
  byte hmacResult[32];
  
  mbedtls_md_context_t ctx;
  mbedtls_md_type_t md_type = MBEDTLS_MD_SHA256;
  
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(md_type), 1);
  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)key, strlen(key));
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)message.c_str(), message.length());
  mbedtls_md_hmac_finish(&ctx, hmacResult);
  mbedtls_md_free(&ctx);
  
  // Convertir en hexadécimal
  String hmacHex = "";
  for (int i = 0; i < 32; i++) {
    char hex[3];
    sprintf(hex, "%02x", hmacResult[i]);
    hmacHex += hex;
  }
  
  return hmacHex;
}

/**
 * Génère un nonce unique basé sur le temps et un compteur.
 * 
 * @return Nonce unique
 */
String generateNonce() {
  static unsigned long counter = 0;
  counter++;
  
  // Nonce = timestamp + counter + random
  unsigned long timestamp = millis();
  int randomValue = random(0, 10000);
  
  return String(timestamp) + "-" + String(counter) + "-" + String(randomValue);
}

/**
 * Ajoute un log dans la queue avec authentification.
 * 
 * @param type Type d'événement
 * @param msg Message descriptif
 * @param ip Adresse IP source
 */
void addLog(String type, String msg, String ip) {
  LogEntry e;
  type.toCharArray(e.type, sizeof(e.type));
  msg .toCharArray(e.msg,  sizeof(e.msg));
  ip  .toCharArray(e.ip,   sizeof(e.ip));
  xQueueSend(logQueue, &e, 0);
}

// ══════════════════════════════════════════════════════
// ── LOGGER AVEC HMAC ──────────────────────────────────
// ══════════════════════════════════════════════════════

/**
 * Tâche d'envoi des logs avec authentification HMAC.
 */
void TaskLogger(void *pvParameters) {
  LogEntry e;
  while (true) {
    if (xQueueReceive(logQueue, &e, portMAX_DELAY)) {
      if (WiFi.status() == WL_CONNECTED) {
        HTTPClient http;
        http.begin(serverName);
        http.addHeader("Content-Type", "application/json");
        http.setTimeout(5000);
        
      
        String type = String(e.type);
        String ip = String(e.ip);
        String msg = String(e.msg);
        msg.replace("\"", "'");  // Échapper les guillemets
        
        time_t now;
        time(&now);
        unsigned long timestamp = (unsigned long) now;
        
        // Générer un nonce unique
        String nonce = generateNonce();
        
    
        // Message = type + ip + msg + timestamp + nonce
        String message = type + "|" + ip + "|" + msg + "|" + String(timestamp) + "|" + nonce;
        String hmac = calculateHMAC(message, SECRET_KEY);
        
       
        String json = "{";
        json += "\"type\":\"" + type + "\",";
        json += "\"ip\":\"" + ip + "\",";
        json += "\"msg\":\"" + msg + "\",";
        json += "\"timestamp\":" + String(timestamp) + ",";
        json += "\"nonce\":\"" + nonce + "\",";
        json += "\"hmac\":\"" + hmac + "\"";
        json += "}";
        
        
        int code = http.POST(json);
        
        if (code == 200) {
          Serial.println("✅ LOG [" + String(code) + "] " + type + " from " + ip);
        } else if (code == 401) {
          Serial.println("🚫 HMAC REJECTED [" + String(code) + "] " + type);
        } else {
          Serial.println("❌ Failed [" + String(code) + "] " + type);
        }
        
        http.end();
      }
    }
  }
}

// ══════════════════════════════════════════════════════
// ── HTTP HANDLERS ─────────────────────────────────────
// ══════════════════════════════════════════════════════

String lastClientIP = "";

void handleRoot() {
  String ip = server.client().remoteIP().toString();
  lastClientIP = ip;
  
  // ✅ VÉRIFIER LE BLOCAGE AVANT DE TRAITER
  if (isIPBlocked(ip)) {
    Serial.printf("🚫 HTTP REJECTED (IP blocked): %s\n", ip.c_str());
    server.send(429, "text/plain", "Too Many Requests - Blocked for 30 seconds");
    return;
  }
  
  // Compter la requête et vérifier DoS
  if (checkAndBlock(ip)) {
    server.send(429, "text/plain", "Too Many Requests - Blocked for 30 seconds");
    return;
  }
  
  addLog("HTTP_SCAN", "Visit /", ip);
  server.send(200, "text/html", String(FPSTR(HONEYPOT_HTML)));
}

void handleLogin() {
  String ip = server.client().remoteIP().toString();
  if (ip == "0.0.0.0" || ip == "") ip = lastClientIP;
  
  // ✅ VÉRIFIER LE BLOCAGE AVANT DE TRAITER
  if (isIPBlocked(ip)) {
    Serial.printf("🚫 HTTP LOGIN REJECTED (IP blocked): %s\n", ip.c_str());
    server.send(429, "text/plain", "Too Many Requests - Blocked");
    return;
  }
  
  // Compter la requête et vérifier DoS
  if (checkAndBlock(ip)) {
    server.send(429, "text/plain", "Too Many Requests - Blocked");
    return;
  }
  
  String user = server.arg("user");
  String pass = server.arg("pass");
  
  addLog("HTTP_LOGIN", "user=" + user + "&pass=" + pass, ip);
  server.send(200, "text/html", "Login failed");
}

void handleNotFound() {
  String ip = server.client().remoteIP().toString();
  
  // ✅ VÉRIFIER LE BLOCAGE AVANT DE TRAITER
  if (isIPBlocked(ip)) {
    Serial.printf("🚫 HTTP 404 REJECTED (IP blocked): %s\n", ip.c_str());
    server.send(429, "text/plain", "Too Many Requests - Blocked");
    return;
  }
  
  // Compter la requête et vérifier DoS
  if (checkAndBlock(ip)) {
    server.send(429, "text/plain", "Too Many Requests - Blocked");
    return;
  }
  
  addLog("HTTP_SCAN", "404: " + server.uri(), ip);
  server.send(404, "text/plain", "Not Found");
}

void TaskHTTP(void *pvParameters) {
  while (true) {
    server.handleClient();
    vTaskDelay(10 / portTICK_PERIOD_MS);
  }
}

// ══════════════════════════════════════════════════════
// ── TELNET ────────────────────────────────────────────
// ══════════════════════════════════════════════════════

void TaskTelnet(void *pvParameters) {
  telnetServer.begin();
  telnetServer.setNoDelay(true);
  
  while (true) {
    WiFiClient client = telnetServer.available();
    if (client) {
      String ip = client.remoteIP().toString();
      
      // ✅ VÉRIFIER LE BLOCAGE AVANT D'ACCEPTER LA CONNEXION
      if (isIPBlocked(ip)) {
        Serial.printf("🚫 TELNET REJECTED (IP blocked): %s\n", ip.c_str());
        client.println("Connection blocked - Too many requests");
        client.stop();
        vTaskDelay(50 / portTICK_PERIOD_MS);
        continue;
      }
      
      // Compter la connexion et vérifier DoS
      if (checkAndBlock(ip)) {
        client.println("Connection blocked - Too many requests");
        client.stop();
        vTaskDelay(50 / portTICK_PERIOD_MS);
        continue;
      }
      
      addLog("TELNET_SCAN", "Connection", ip);
      client.println("Welcome to IoT device");
      client.print("login: ");
      
      unsigned long t = millis();
      String buffer = "";
      int cmdCount = 0;
      
      while (client.connected() && millis() - t < 30000) {
        // ✅ VÉRIFIER LE BLOCAGE PENDANT LA SESSION
        if (isIPBlocked(ip)) {
          Serial.printf("🚫 TELNET SESSION TERMINATED (IP blocked): %s\n", ip.c_str());
          client.println("Connection terminated - IP blocked");
          break;
        }
        
        if (client.available()) {
          char c = client.read();
          
          if (c == '\n' || c == '\r') {
            if (buffer.length() > 0) {
              cmdCount++;
              
              addLog("TELNET_CMD", buffer, ip);
              
              if (buffer.indexOf("ls") >= 0) {
                client.println("bin  etc  home  tmp  usr");
              } else if (buffer.indexOf("cat") >= 0) {
                client.println("Permission denied");
              } else {
                client.println("Command not found");
              }
              
              buffer = "";
              client.print("# ");
              
              if (cmdCount > 10) {
                addLog("TELNET_BRUTE", "Too many commands: " + String(cmdCount), ip);
                cmdCount = 0;
              }
            }
            t = millis();
          } else if (c != '\r') {
            buffer += c;
            if (buffer.length() > 200) {
              buffer = buffer.substring(buffer.length() - 200);
            }
          }
        }
        vTaskDelay(10 / portTICK_PERIOD_MS);
      }
      
      client.stop();
    }
    vTaskDelay(50 / portTICK_PERIOD_MS);
  }
}

// ══════════════════════════════════════════════════════
// ── MQTT ──────────────────────────────────────────────
// ══════════════════════════════════════════════════════

void onMqttLog(String type, String msg, String ip) {
  // ✅ VÉRIFIER LE BLOCAGE AVANT DE LOGGER
  if (isIPBlocked(ip)) {
    Serial.printf("🚫 MQTT LOG REJECTED (IP blocked): %s\n", ip.c_str());
    return; // Ne pas logger
  }
  
  // Compter la requête et vérifier DoS
  checkAndBlock(ip);
  
  addLog(type, msg, ip);
}

void onMqttEvent(MqttEvent evt) {}

// ══════════════════════════════════════════════════════
// ── FTP ───────────────────────────────────────────────
// ══════════════════════════════════════════════════════

void onFtpLog(String type, String msg, String ip) {
  // ✅ VÉRIFIER LE BLOCAGE AVANT DE LOGGER
  if (isIPBlocked(ip)) {
    Serial.printf("🚫 FTP LOG REJECTED (IP blocked): %s\n", ip.c_str());
    return; // Ne pas logger
  }
  
  // Compter la requête et vérifier DoS
  checkAndBlock(ip);
  
  Serial.printf("📡 FTP Request from %s\n", ip.c_str());
  addLog(type, msg, ip);
}

void onFtpEvent(FtpEvent evt) {}

// ══════════════════════════════════════════════════════
// ── DNS ───────────────────────────────────────────────
// ══════════════════════════════════════════════════════

void onDnsLog(String type, String msg, String ip) {
  // ✅ VÉRIFIER LE BLOCAGE AVANT DE LOGGER
  if (isIPBlocked(ip)) {
    Serial.printf("🚫 DNS LOG REJECTED (IP blocked): %s\n", ip.c_str());
    return; // Ne pas logger
  }
  
  // Compter la requête et vérifier DoS
  checkAndBlock(ip);
  
  addLog(type, msg, ip);
}

void onDnsEvent(DnsEvent evt) {}

// ══════════════════════════════════════════════════════
// ── DÉBLOCAGE AUTOMATIQUE ET AFFICHAGE ────────────────
// ══════════════════════════════════════════════════════

/**
 * Tâche de surveillance et déblocage automatique des IPs.
 * Vérifie toutes les 5 secondes si des IPs doivent être débloquées.
 */
void TaskBlockedIPs(void *pvParameters) {
  while (true) {
    unsigned long now = millis();
    bool hasBlocked = false;
    
    for (auto it = ipTracker.begin(); it != ipTracker.end(); ++it) {
       String ip = it->first;
      if (it->second.isBlocked) {
        // Vérifier si le temps de blocage est écoulé
        if (now >= it->second.blockUntil) {
          // ✅ DÉBLOCAGE AUTOMATIQUE
          
          Serial.printf("🔓 AUTO-UNBLOCKED: %s\n", ip.c_str());
          addLog("UNBLOCKED", "IP auto-unblocked after 30s timeout", ip);
          
          // Réinitialiser l'état
          it->second.isBlocked = false;
          it->second.requestCount = 0;
          it->second.lastSeen = 0;
          it->second.blockUntil = 0;
          
        } else {
          // Afficher les IPs encore bloquées
          if (!hasBlocked) {
            Serial.println("\n📋 Currently blocked IPs:");
            hasBlocked = true;
          }
          
          unsigned long remaining = (it->second.blockUntil - now) / 1000;
          Serial.printf("   - %s (remaining: %lu seconds)\n", 
                        ip.c_str(), remaining);
        }
      }
    }
    
    // Vérifier toutes les 5 secondes
    vTaskDelay(5000 / portTICK_PERIOD_MS);
  }
}

// ══════════════════════════════════════════════════════
// ── SETUP ─────────────────────────────────────────────
// ══════════════════════════════════════════════════════

void setup() {
  Serial.begin(115200);
  WiFi.begin(ssid, password);
  
  Serial.println("\n🔄 Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
    Serial.print(" Status: ");
    Serial.println(WiFi.status());
  }
  
  Serial.println("\n✅ WiFi Connected!");
  Serial.println("IP Address: " + WiFi.localIP().toString());
  configTime(gmtOffset_sec, daylightOffset_sec, ntpServer);

  Serial.println("⏰ Sync NTP...");
  time_t now = time(nullptr);

  while (now < 100000) {
    delay(500);
    Serial.print(".");
    now = time(nullptr);
  }

  Serial.println("\n✅ Time synced!");

  Serial.println("Server URL: " + String(serverName));
  
  // HTTP
  server.on("/", handleRoot);
  server.on("/login", HTTP_POST, handleLogin);
  server.onNotFound(handleNotFound);
  server.begin();
  
  // FakeMQTT
  fakeMqtt.begin();
  fakeMqtt.onLog(onMqttLog);
  fakeMqtt.onEvent(onMqttEvent);
  
  // FakeFTP
  fakeFTP.begin();
  fakeFTP.onLog(onFtpLog);
  fakeFTP.onEvent(onFtpEvent);
  
  // FakeDNS
  fakeDNS.begin();
  fakeDNS.onLog(onDnsLog);
  fakeDNS.onEvent(onDnsEvent);
  
  // Queue
  logQueue = xQueueCreate(100, sizeof(LogEntry));
  
  // Tasks
  fakeMqtt.startTask(1, 2);
  fakeFTP.startTask(0, 1);
  fakeDNS.startTask(0, 1);
  xTaskCreatePinnedToCore(TaskHTTP,   "HTTP",   6000, NULL, 1, NULL, 0);
  xTaskCreatePinnedToCore(TaskTelnet, "TELNET", 8000, NULL, 1, NULL, 1);
  xTaskCreatePinnedToCore(TaskLogger, "LOGGER", 10000, NULL, 2, NULL, 0);
  xTaskCreatePinnedToCore(TaskBlockedIPs, "BLOCKED_IPS", 4096, NULL, 1, NULL, 1);
  
  Serial.println("\n🔥 AI-Powered Honeypot Active (SECURED)!");
  Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
  Serial.println("   HTTP      → port 80");
  Serial.println("   TELNET    → port 23");
  Serial.println("   FakeMQTT  → port 1883");
  Serial.println("   FakeFTP   → port 21");
  Serial.println("   FakeDNS   → port 53");
  Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
  Serial.println("🔐 Security features:");
  Serial.println("   - HMAC-SHA256 authentication");
  Serial.println("   - Nonce-based anti-replay");
  Serial.println("   - Timestamp validation");
  Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
  Serial.println("✅ DoS Detection:  ENABLED");
  Serial.println("   - ALERT: 10 requests/10s");
  Serial.println("   - BLOCK: 15 requests/10s");
  Serial.println("✅ Block duration: 30 seconds");
  Serial.println("✅ Auto-unblock:   ENABLED (every 5s check)");
  Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
}

void loop() {
  vTaskDelay(1000 / portTICK_PERIOD_MS);
}
