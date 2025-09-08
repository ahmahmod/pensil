# OTA Firmware Update on FIT IoT-LAB Nodes

This guide describes how to perform an **Over-the-Air (OTA) firmware update** by transmitting the entire firmware through the network on **FIT IoT-LAB M3** nodes.

- **Testbed:** FIT IoT-LAB 

---

## ⚙️ Client Setup

### 1. Build the Initial Image
```bash
BOARD=iotlab-m3 USE_ETHOS=0 FEATURES_REQUIRED+=riotboot UDP_RELIABLE=0 DEFAULT_CHANNEL=15 make
```

### 2. Flash the Device
Flash the generated image (`slot0-extended.bin`) onto the client node:
```bash
iotlab-node --flash bin/iotlab-m3/riotboot_files/slot0-extended.bin
```

---

## 🌐 CoAP Server Setup

### 1. Publish the New Update
Copy the new update to the CoAP server directory:
```bash
BOARD=iotlab-m3 SUIT_COAP_SERVER=[{SERVER_IP}] UDP_RELIABLE=1 make suit/publish
```

### 2. Run the CoAP Server
Start the CoAP file server:
```bash
aiocoap-fileserver -vvvv
```

### 3. Notify the Node of the Available Update
Inform the client node about the update:
```bash
SUIT_COAP_SERVER=[{SERVER_IP}] \
SUIT_CLIENT=[{CLIENT_IP}] \
BOARD=iotlab-m3 make suit/notify
```

---

## 📌 Notes
- The CoAP server must be running **before** sending the notification command.