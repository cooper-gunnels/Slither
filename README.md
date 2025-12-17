# Slither - Encrypted Chat Application

## Introduction & Design
Slither is a secure, real-time messaging application designed to facilitate private communication over local or public networks.

The system is built on a **Client-Server architecture** that prioritizes speed and security:
* **Real-Time Relay:** The core of the application is a **Flask + Socket.IO** server that acts as a central hub. It maintains active connections and instantly broadcasts messages to all users in the chat room without storing them permanently.
* **Encrypted Payloads:** To ensure privacy, messages are encrypted before transmission. The server relays these encrypted packets, ensuring that the message content remains secure during transit.
---

# Slither Client - Installation & Setup

This directory contains the client-side code for the Slither encrypted chat application. The client relies on a server to act as a real-time relay for encrypted messages between clients using Flask and Socket.IO.

## Prerequisites

Before you begin, ensure you have the following installed on your machine:

* **Python 3.10** or newer.
    * Verify by running: `python --version` (or `python3 --version` on Mac/Linux).
* **pip** (Python Package Installer).

---


## Installation
### 1. Create a Virtual Environment
Navigate to folder with client files.
```powershell
python -m venv venv
```
### 2. Activate Virtual Environment
**Windows:**
```powershell
.\venv\Scripts\Activate
```

**MacOS/Linux:**
```powershell
source venv/bin/activate
```
### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Run Python Client
```bash
python slither_client.py
```

## Configuration
### Changing server Destination
If you want the client to connect to your own server (e.g., on a local network or via a tunneling service), you need to change the ```SERVER_URL``` variable.
#### 1. Open ```slither_client.py``` in a text editor.
Locate: 
```python
SERVER_URL = "https://flask.cgunnels.org"
```
#### 2. Change URL server address
    
```python
SERVER_URL = "<your-server-address>"
```


# Slither Server - Installation & Setup

This directory contains the server-side code for the Slither encrypted chat application. The server acts as a real-time relay for encrypted messages between clients using Flask and Socket.IO.

## Prerequisites

Before you begin, ensure you have the following installed on your machine:

* **Python 3.10** or newer.
    * Verify by running: `python --version` (or `python3 --version` on Mac/Linux).
* **pip** (Python Package Installer).

---


## Installation
### 1. Create a Virtual Environment
Navigate to folder with server files.
```powershell
python -m venv venv
```
### 2. Activate Virtual Environment
**Windows:**
```powershell
.\venv\Scripts\Activate
```

**MacOS/Linux:**
```powershell
source venv/bin/activate
```
### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Run Python Server
```bash
python slither_server.py
```

## Configuration
### Changing server Destination
If you want to host this server so other computers can access it (e.g., on a local network or via a tunneling service), you need to change the Host and Port.
#### 1. Open ```slither_server.py``` in a text editor.


#### 2. Change Destination
- **For Local Only (Default):** 
        
    ```HOST = os.getenv("CHAT_HOST", "127.0.0.1")```. 
- **To Allow External Connections:** 

    ```HOST = os.getenv("CHAT_HOST", "0.0.0.0")```. 

---

# Authors 
**Project Team:**

-   Cooper Gunnels

-   Sumner Kirby

-   Ryan King

**Rights:** All rights reserved. This application was developed for educational purposes to demonstrate secure network programming concepts.
