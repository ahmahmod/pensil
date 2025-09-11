# OTA Firmware Update on FIT IoT-LAB Nodes

This guide describes how to perform an **Over-the-Air (OTA) Femto-containers** by transmitting the needed femto containers through the network on **FIT IoT-LAB M3** nodes.

- **Testbed:** FIT IoT-LAB 

---

## ⚙️ Client Setup

### 1. Build the Initial Image
```bash
BOARD=iotlab-m3 UDP_RELIABLE=0 DEFAULT_CHANNEL=15 make
```

### 2. Flash the Device
Flash the generated image onto the client node:
```bash
iotlab-node --flash bin/iotlab-m3/udp_unreliable.bin
```

---

## 🌐 CoAP Server Setup

### 1. Publish the New Update
Build the binaries of the send & rec virtual functions from the `reliable_udp_pensil` folder:

```make -C send clean all```

```make -C rec clean all```

Move the resulted binaries to the `update_bin_files` folder.
```bash
cp send/send.bin ../update_bin_files
cp rec/rec.bin ../update_bin_files
```

Then, build their Update Package (SUIT MANIFEST) using:
```bash
./create.sh
```
Note: modify the SERVER IP to match your server IP.


### 2. Run the CoAP Server
Start the CoAP file server:
```bash
aiocoap-fileserver -vvvv
```

### 3. Notify the Node of the Available Update
Inform the client node about the update:
```bash
aiocoap-client -m POST coap://[{CLEINT_IP}]/suit/trigger --payload coap://[{SERVER_IP}]/send_manifest.signed
aiocoap-client -m POST coap://[{CLEINT_IP}]/suit/trigger --payload coap://[{SERVER_IP}]/rec_manifest.signed
```

---

## 📌 Notes
- The CoAP server must be running **before** sending the notification command.  
