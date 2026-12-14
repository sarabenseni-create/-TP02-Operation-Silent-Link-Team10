# TP N°02 — Operation Silent Link: Securing a Communication Link on an Arduino Uno

**University of Batna 2 — Mustapha Ben Boulaïd**  
**Faculty of Technology — Department of Electrical Engineering (Électrotechnique)**  
**Level & Module:** CESE – ING 5 | Embedded Systems Security (2026/2027)  
**Instructor:** Prof. Roufaida Nezar  
**Students (Team 10):** Ben Essenni Sara & Gaidi Safa  

---

## 1. Description

This repository contains the practical implementation, simulation logs, and security analysis for **TP N°02 ("Operation Silent Link")**. The lab models an in-vehicle communication link between a **Sensor Node** (transmitting engine temperature every 3 seconds and periodic `CMD=LOCK` commands) and a **Body Controller** (managing the vehicle door lock and security alarm) on an **Arduino Uno** simulated in Wokwi.

Three progressive security configurations (`#define MODE`) were evaluated for **Team 10** (`#define TEAM 10`):
1. **MODE 1 (Plaintext):** Unencrypted transmission (`P <counter> <payload>`), demonstrating total vulnerability to passive eavesdropping and active message injection.
2. **MODE 2 (AES-128-CTR Encryption):** Confidentiality via counter-mode stream encryption (`E <counter> <ciphertext>`), demonstrating processing overhead on an 8-bit MCU, keystream reuse vulnerabilities (`REUSE_COUNTER 1`), **Bit-Flipping** malleability attacks, and **Replay** attacks.
3. **MODE 3 (AES-128-CTR + 4-Byte MAC + Monotonic Counter):** Full authenticated encryption (`A <counter> <ciphertext> <mac>`) aligned with **AUTOSAR SecOC**, guaranteeing **Confidentiality, Integrity, Authenticity, and Freshness**.

---

## 2. Execution

### Live Wokwi Simulation
The complete circuit and firmware can be executed directly online without local installation:
* **Wokwi Project Link (Team 10):** [https://wokwi.com/projects/483372549946979329](https://wokwi.com/projects/483372549946979329)

### Repository Structure
* `README.md` — Project overview, execution instructions, and experimental results summary.
* `logs.txt` — Complete Serial Monitor traffic captures and attack injection logs across `MODE 1`, `MODE 2`, and `MODE 3`.
* `sketch.ino` — Completed Arduino firmware with blanks 1–6 implemented for `TEAM 10`.
* `diagram.json` — Wokwi hardware wiring description (Arduino Uno, Red Door LED on pin 13, Yellow Alarm LED on pin 12, Key Fob button on pin 2, Potentiometer on A0, and Node Power slide switch on pin 4).

### Steps to Run
1. Open the Wokwi project link above (or import `sketch.ino` and `diagram.json` into [wokwi.com](https://wokwi.com)).
2. Verify the configuration block at the top of `sketch.ino`:
   ```cpp
   #define TEAM 10
   #define MODE 3          // 1 = Plaintext, 2 = AES-CTR, 3 = AES-CTR + MAC
   #define REUSE_COUNTER 0 // Keep 0 for normal monotone counter operation
   ```
3. Click the green **Start Simulation** button and interact via the circuit controls or Serial Monitor input field.

---

## 3. Experimental Results (Team 10)

### Performance & Security Comparison

| Operating Mode | Frame Format | Processing Time (µs) | Confidentiality | Integrity | Authenticity | Freshness |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **MODE 1: Plaintext** | `P <cnt> <msg>` | `128 – 144 µs` | No | No | No | No |
| **MODE 2: AES-CTR** | `E <cnt> <hex>` | `1324 – 1356 µs` | Yes | No | No | No |
| **MODE 3: AES-CTR + MAC** | `A <cnt> <hex> <mac>` | `3680 µs` | Yes | Yes | Yes | Yes |

### Key Attack & Defense Findings
* **Bit-Flipping Attack (`MODE 2`):** Intercepted lock frame `E 77 fbb0df84a3137cb1` (`CMD=LOCK`) was XORed with mask `00000000031f0605` to produce `E 77 fbb0df84a00c7ab4`, unlocking the door (`CMD=OPEN`) without knowing `KEY_ENC`.
* **Counter Reuse (`REUSE_COUNTER 1`):** Locking the counter at `1` produced identical ciphertexts (`E 1 91214b72102615fc80`) for repeated `TEMP=15.0` readings, confirming keystream reuse.
* **Full Protection (`MODE 3`):** Replayed frames (`old counter`), modified ciphertexts (`wrong MAC`), and unauthenticated frames (`expected MODE 3 frame`) were immediately rejected with the **Yellow Alarm LED** activated, while legitimate key fob presses unlocked the door (**Red LED ON**).