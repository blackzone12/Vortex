# VORTEX PRO 🌀
### Advanced Handshake Decryption & Signal Analysis Suite

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue?style=for-the-badge&logo=python)
![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20Android-orange?style=for-the-badge)

Vortex PRO is a high-performance, cross-platform tool designed for the analysis and decryption of wireless handshakes. It supports modern protocols including **WPA2 (4-Way Handshake)**, **WPA3 (SAE/Dragonfly)**, and **PMKID (Clientless Attacks)**. 

Leveraging multi-threaded cryptographic verification, Vortex PRO is optimized for speed, reliability, and precision in security research environments.

---

## ⚡ Core Features
- **Multi-Protocol Support**: Decrypts WPA2-Personal and identifies WPA3-SAE & PMKID attack vectors.
- **Clientless Cracking**: Specialized engine for PMKID extraction from RSN Information Elements.
- **High-Performance Architecture**: Automatically scales across all available CPU cores using parallel processing.
- **Intelligent Scanning**: Deep-signature scanning for EAPOL frames (0x888e) even in complex encapsulations.
- **Interactive UI**: Sleek, modern terminal interface with real-time progress and protocol identification.
- **Organized Results**: Automatically generates detailed decryption reports in the `results/` directory.

---

## 🚀 Installation & Setup

### 🪟 Windows
1. Install [Python 3.8+](https://www.python.org/downloads/).
2. Install [Npcap](https://nmap.org/npcap/) (Required for Scapy packet analysis).
3. Open PowerShell/CMD and navigate to the project folder.
4. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
5. Run the tool:
   ```powershell
   python vortex.py
   ```

### 🐧 Linux (Kali / Ubuntu / Debian)
1. Ensure Python 3 is installed:
   ```bash
   sudo apt update && sudo apt install python3 python3-pip -y
   ```
2. Install dependencies:
   ```bash
   pip3 install -r requirements.txt
   ```
3. Run the tool:
   ```bash
   python3 vortex.py
   ```

### 📱 Android (Termux)
1. Install [Termux](https://termux.dev/) from F-Droid.
2. Update packages and install Python:
   ```bash
   pkg update && pkg upgrade -y
   ```
   ```bash
   pkg install python python-pip -y
   ```
3. Install required system headers for cryptography:
   ```bash
   pkg install clang make libffi openssl -y
   ```
4. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
5. Run the tool:
   ```bash
   python vortex.py
   ```

---

## 🛠️ How It Works

Vortex PRO operates by performing an **Offline Dictionary Attack**. Since modern wireless passwords are hashed, they cannot be "reversed." Instead, the tool replicates the network's cryptographic math:

1. **Extraction**: It scans the `.pcap` for the SSID and either the 4-way EAPOL handshake, PMKID, or SAE exchange.
2. **Derivation**: For every candidate in the wordlist, it derives the **PMK** (Pairwise Master Key).
3. **Synthesis**: It generates a local **MIC** (Message Integrity Code) using the captured Nonces and MAC addresses.
4. **Verification**: If the calculated MIC matches the MIC from the capture file, the key is recovered.

---

## 📋 Usage Instructions
1. Prepare your handshake capture file (`.pcap` or `.cap`).
2. Run `python vortex.py`.
3. Enter the path to your **Capture File** when prompted.
4. Enter the path to your **Wordlist (.txt)**.
5. Vortex will identify the protocol and initiate the attack.
6. Recovered keys are saved in `results/<SSID>.txt`.

---

## 🤝 Contributing
Contributions are welcome! If you have suggestions for new features, protocol supports, or performance improvements, please follow these steps:
1. **Fork** the repository.
2. Create a new **Branch** (`git checkout -b feature/AmazingFeature`).
3. **Commit** your changes (`git commit -m 'Add some AmazingFeature'`).
4. **Push** to the Branch (`git push origin feature/AmazingFeature`).
5. Open a **Pull Request**.

---

## ⭐ Support
If you find this tool useful, please consider giving it a **Star** on GitHub to help others find it!

---

## ⚖️ License
Distributed under the **MIT License**. See `LICENSE` for more information.

---

## ⚠️ Legal Disclaimer
Vortex PRO is intended for **authorized security auditing** and **educational purposes** only. Using this tool to access networks without explicit permission is illegal and unethical. The developers assume no liability for misuse.

---
*Built for the next generation of wireless security research.*
