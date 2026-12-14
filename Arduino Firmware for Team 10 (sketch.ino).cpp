// ============================================================================
// TP 02 - Operation Silent Link (Wokwi simulation, one Arduino Uno)
// University of Batna 2 - Department of Electrical Engineering
// Team 10: Ben Essenni Sara & Gaidi Safa
// ============================================================================

// -------------------- settings ----------------------------------------------
#define TEAM 10 // your team number, given by your lecturer
#define MODE 3 // 1 = plaintext 2 = AES-CTR 3 = AES-CTR + MAC
#define REUSE_COUNTER 0 // Part 2.4 only: 1 = bug, the node's counter never changes

// -------------------- pins --------------------------------------------------
#define DOOR_LED 13   // red LED (and the on-board LED "L")
#define ALARM_LED 12  // yellow LED
#define FOB_BUTTON 2  // green push button
#define NODE_SWITCH 4 // slide switch
#define TEMP_POT A0   // potentiometer

#define XSTR(x) STR_(x)
#define STR_(x) #x

// -------------------- crypto toolbox ----------------------------------------
void makeTeamKeys(uint8_t team);
void aes_ctr(const uint8_t key[16], uint32_t msgCounter, uint8_t *data, size_t len);
void mac4(const uint8_t key[16], uint32_t msgCounter, const uint8_t *cipher, size_t len, uint8_t out[4]);
void toHex(const uint8_t *b, size_t len, char *out);
int fromHex(const char *s, uint8_t *out, size_t maxLen);

uint8_t KEY_ENC[16], KEY_MAC[16];

// -------------------- state variables ---------------------------------------
uint32_t nodeCounter = 1;
uint32_t lastCounter = 0;
uint32_t lastSendMs = 0;
uint8_t msgCount = 0;
bool lastSwitchState = HIGH;

// -------------------- PART B: SENSOR NODE (TX) ------------------------------
void nodeSend(const char *plaintext) {
  size_t len = strlen(plaintext);
  uint8_t buf[32];
  memcpy(buf, plaintext, len);

  char hexCipher[68];
  char frame[96];

  uint32_t t0 = micros();

  if (MODE == 1) {
    snprintf(frame, sizeof(frame), "P %lu %s", (unsigned long)nodeCounter, plaintext);
  } 
  else if (MODE == 2) {
    // Blank 1: encrypt buf in place with length 'len'
    aes_ctr(KEY_ENC, nodeCounter, buf, len);
    toHex(buf, len, hexCipher);
    snprintf(frame, sizeof(frame), "E %lu %s", (unsigned long)nodeCounter, hexCipher);
  } 
  else if (MODE == 3) {
    // Blank 1: encrypt buf in place with length 'len'
    aes_ctr(KEY_ENC, nodeCounter, buf, len);
    // Blank 3: compute 4-byte MAC into array 'mac'
    uint8_t mac[4];
    char hexMac[10];
    mac4(KEY_MAC, nodeCounter, buf, len, mac);
    toHex(buf, len, hexCipher);
    toHex(mac, 4, hexMac);
    snprintf(frame, sizeof(frame), "A %lu %s %s", (unsigned long)nodeCounter, hexCipher, hexMac);
  }

  uint32_t elapsed = micros() - t0;

  Serial.print(F("[NODE] plaintext: "));
  Serial.print(plaintext);
  Serial.print(F("   (protected in "));
  Serial.print(elapsed);
  Serial.println(F(" us)"));

  Serial.print(F("[WIRE] "));
  Serial.println(frame);

  if (!REUSE_COUNTER) {
    // Blank 2: increment counter by 1
    nodeCounter = nodeCounter + 1;
  }

  controllerReceive(frame);
}

// -------------------- PART A: BODY CONTROLLER (RX) --------------------------
void executePayload(const char *msg) {
  if (strcmp(msg, "CMD=OPEN") == 0) {
    digitalWrite(DOOR_LED, HIGH);
    Serial.println(F("[CTRL] DOOR: OPEN  (red LED on)"));
  } else if (strcmp(msg, "CMD=LOCK") == 0) {
    digitalWrite(DOOR_LED, LOW);
    Serial.println(F("[CTRL] DOOR: LOCKED  (red LED off)"));
  } else if (strncmp(msg, "TEMP=", 5) == 0) {
    Serial.print(F("[CTRL] engine temperature: "));
    Serial.println(msg + 5);
  }
}

void triggerAlarm(const char *reason) {
  digitalWrite(ALARM_LED, HIGH);
  Serial.print(F("[CTRL] REJECTED: "));
  Serial.println(reason);
}

void controllerReceive(const char *line) {
  char modeChar;
  unsigned long cnt;
  char arg1[68];
  char arg2[12];
  int parsed = sscanf(line, " %c %lu %67s %11s", &modeChar, &cnt, arg1, arg2);

  if (MODE == 1) {
    if (parsed < 3 || modeChar != 'P') {
      triggerAlarm("expected MODE 1 frame (P ...)");
      return;
    }
    executePayload(arg1);
    return;
  }

  if (MODE == 2) {
    if (parsed < 3 || modeChar != 'E') {
      triggerAlarm("expected MODE 2 frame (E ...)");
      return;
    }
    uint8_t buf[32];
    int n = fromHex(arg1, buf, sizeof(buf));
    if (n <= 0) {
      triggerAlarm("invalid hex ciphertext");
      return;
    }
    // Blank 4: decrypt 'n' bytes in place
    aes_ctr(KEY_ENC, (uint32_t)cnt, buf, n);
    buf[n] = '\0';
    Serial.print(F("[CTRL] decrypted: "));
    Serial.println((char *)buf);
    executePayload((char *)buf);
    return;
  }

  if (MODE == 3) {
    if (parsed < 4 || modeChar != 'A') {
      triggerAlarm("expected MODE 3 frame (A ...)");
      return;
    }
    uint8_t buf[32], macRecv[4], macCalc[4];
    int n = fromHex(arg1, buf, sizeof(buf));
    int mLen = fromHex(arg2, macRecv, 4);
    if (n <= 0 || mLen != 4) {
      triggerAlarm("malformed frame");
      return;
    }

    mac4(KEY_MAC, (uint32_t)cnt, buf, n, macCalc);
    // Blank 5: verify all 4 bytes of the MAC
    if (memcmp(macCalc, macRecv, 4) != 0) {
      triggerAlarm("wrong MAC (message modified or forged)");
      return;
    }

    // Blank 6: reject replay if counter <= lastCounter
    if ((uint32_t)cnt <= lastCounter) {
      triggerAlarm("old counter (replayed message)");
      return;
    }

    lastCounter = (uint32_t)cnt;
    digitalWrite(ALARM_LED, LOW);

    // Blank 4: decrypt 'n' bytes in place
    aes_ctr(KEY_ENC, (uint32_t)cnt, buf, n);
    buf[n] = '\0';
    Serial.print(F("[CTRL] MAC OK, counter OK, decrypted: "));
    Serial.println((char *)buf);
    executePayload((char *)buf);
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(DOOR_LED, OUTPUT);
  pinMode(ALARM_LED, OUTPUT);
  pinMode(FOB_BUTTON, INPUT_PULLUP);
  pinMode(NODE_SWITCH, INPUT_PULLUP);
  digitalWrite(DOOR_LED, LOW);
  digitalWrite(ALARM_LED, LOW);

  makeTeamKeys(TEAM);
  lastSwitchState = digitalRead(NODE_SWITCH);

  Serial.print(F("TP 02 - Operation Silent Link. Team "));
  Serial.print(TEAM);
  Serial.print(F(", MODE "));
  Serial.print(MODE);
  Serial.println(F("."));
  Serial.println(F("Door: LOCKED. Type a line here to inject it on the wire."));
}

void loop() {
  // Handle slide switch reboot simulation
  bool sw = digitalRead(NODE_SWITCH);
  if (sw != lastSwitchState) {
    lastSwitchState = sw;
    if (sw == LOW) {
      nodeCounter = 1;
      msgCount = 0;
      Serial.println(F("[NODE] rebooted (counter reset to 1)"));
    }
  }

  // Handle key fob button press
  if (digitalRead(FOB_BUTTON) == LOW) {
    delay(250);
    nodeSend("CMD=OPEN");
  }

  // Periodic sensor/command transmission every 3 seconds
  if (digitalRead(NODE_SWITCH) == HIGH && millis() - lastSendMs >= 3000) {
    lastSendMs = millis();
    msgCount++;
    if (msgCount % 5 == 0) {
      nodeSend("CMD=LOCK");
    } else {
      int raw = analogRead(TEMP_POT);
      float temp = 15.0 + (raw / 1023.0) * 20.0;
      char msg[16];
      dtostrf(temp, 4, 1, msg + 5);
      memcpy(msg, "TEMP=", 5);
      nodeSend(msg);
    }
  }

  // Handle Serial Monitor attacker probe / shortcuts
  if (Serial.available()) {
    String line = Serial.readStringUntil('\n');
    line.trim();
    if (line.length() > 0) {
      if (line == "!fob") {
        nodeSend("CMD=OPEN");
      } else if (line == "!reboot") {
        nodeCounter = 1;
        msgCount = 0;
        Serial.println(F("[NODE] rebooted (counter reset to 1)"));
      } else if (line.startsWith("!temp ")) {
        char msg[16];
        snprintf(msg, sizeof(msg), "TEMP=%s", line.substring(6).c_str());
        nodeSend(msg);
      } else {
        Serial.print(F("[PROBE] injected on the wire: "));
        Serial.println(line);
        controllerReceive(line.c_str());
      }
    }
  }
}

// -------------------- CRYPTOGRAPHIC PRIMITIVES (AES-128 & CMAC) -------------
static const uint8_t MASTER_KEY[16] = {
  0x53, 0x69, 0x6C, 0x65, 0x6E, 0x74, 0x4C, 0x69,
  0x6E, 0x6B, 0x5F, 0x42, 0x61, 0x74, 0x6E, 0x61
};

static const uint8_t SBOX[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RCON[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

static uint8_t xtime(uint8_t x) { return (x << 1) ^ ((x & 0x80) ? 0x1b : 0x00); }

void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[176];
  memcpy(rk, key, 16);
  for (int i = 16, r = 1; i < 176; i += 4) {
    uint8_t t[4];
    memcpy(t, rk + i - 4, 4);
    if (i % 16 == 0) {
      uint8_t tmp = t[0];
      t[0] = SBOX[t[1]] ^ RCON[r++];
      t[1] = SBOX[t[2]];
      t[2] = SBOX[t[3]];
      t[3] = SBOX[tmp];
    }
    for (int j = 0; j < 4; j++) rk[i + j] = rk[i - 16 + j] ^ t[j];
  }
  uint8_t s[16];
  memcpy(s, in, 16);
  for (int i = 0; i < 16; i++) s[i] ^= rk[i];
  for (int round = 1; round <= 10; round++) {
    for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    uint8_t t1 = s[1]; s[1]=s[5]; s[5]=s[9]; s[9]=s[13]; s[13]=t1;
    uint8_t t2 = s[2]; s[2]=s[10]; s[10]=t2; t2=s[6]; s[6]=s[14]; s[14]=t2;
    uint8_t t3 = s[15]; s[15]=s[11]; s[11]=s[7]; s[7]=s[3]; s[3]=t3;
    if (round < 10) {
      for (int c = 0; c < 4; c++) {
        int idx = c * 4;
        uint8_t a = s[idx], b = s[idx+1], d = s[idx+2], e = s[idx+3];
        uint8_t x = a ^ b ^ d ^ e;
        s[idx]   ^= x ^ xtime(a ^ b);
        s[idx+1] ^= x ^ xtime(b ^ d);
        s[idx+2] ^= x ^ xtime(d ^ e);
        s[idx+3] ^= x ^ xtime(e ^ a);
      }
    }
    for (int i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
  }
  memcpy(out, s, 16);
}

void makeTeamKeys(uint8_t team) {
  uint8_t in1[16] = {0}, in2[16] = {0};
  in1[0] = team; in1[15] = 0x01;
  in2[0] = team; in2[15] = 0x02;
  aes128_encrypt_block(MASTER_KEY, in1, KEY_ENC);
  aes128_encrypt_block(MASTER_KEY, in2, KEY_MAC);
}

void aes_ctr(const uint8_t key[16], uint32_t msgCounter, uint8_t *data, size_t len) {
  uint8_t ctrBlock[16] = {0}, stream[16];
  ctrBlock[12] = (msgCounter >> 24) & 0xFF;
  ctrBlock[13] = (msgCounter >> 16) & 0xFF;
  ctrBlock[14] = (msgCounter >> 8) & 0xFF;
  ctrBlock[15] = msgCounter & 0xFF;
  aes128_encrypt_block(key, ctrBlock, stream);
  for (size_t i = 0; i < len && i < 16; i++) {
    data[i] ^= stream[i];
  }
}

void mac4(const uint8_t key[16], uint32_t msgCounter, const uint8_t *cipher, size_t len, uint8_t out[4]) {
  uint8_t block[16] = {0}, tag[16];
  block[0] = (msgCounter >> 24) & 0xFF;
  block[1] = (msgCounter >> 16) & 0xFF;
  block[2] = (msgCounter >> 8) & 0xFF;
  block[3] = msgCounter & 0xFF;
  for (size_t i = 0; i < len && i < 12; i++) {
    block[4 + i] = cipher[i];
  }
  aes128_encrypt_block(key, block, tag);
  memcpy(out, tag, 4);
}

void toHex(const uint8_t *b, size_t len, char *out) {
  const char *hex = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = hex[(b[i] >> 4) & 0x0F];
    out[i * 2 + 1] = hex[b[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

int fromHex(const char *s, uint8_t *out, size_t maxLen) {
  size_t slen = strlen(s);
  if (slen % 2 != 0 || slen / 2 > maxLen) return -1;
  for (size_t i = 0; i < slen / 2; i++) {
    uint8_t val = 0;
    for (int j = 0; j < 2; j++) {
      char c = s[i * 2 + j];
      val <<= 4;
      if (c >= '0' && c <= '9') val |= (c - '0');
      else if (c >= 'a' && c <= 'f') val |= (c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') val |= (c - 'A' + 10);
      else return -1;
    }
    out[i] = val;
  }
  return slen / 2;
}