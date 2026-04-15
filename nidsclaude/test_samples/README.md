# 🧪 Malware Analysis — Test Sample Suite

A collection of files to exercise every feature and scoring path in `malware_analysis.py`.

---

## File Overview & Expected Results

| # | File | Type | Expected Score | Expected Verdict |
|---|------|------|---------------|-----------------|
| 1 | `01_clean_document.txt`   | Plain text, no IOCs    | 0–5   | ✅ CLEAN / UNKNOWN |
| 2 | `02_url_ip_embedded.txt`  | URLs + IPs only        | 25–35 | 🟡 LOW / MEDIUM RISK |
| 3 | `03_registry_paths.reg`   | Registry paths only    | 15–20 | 🟡 LOW RISK |
| 4 | `04_suspicious_api_stub.txt` | APIs + URLs + IPs + Registry | 60–80 | 🔴 HIGH RISK |
| 5 | `05_powershell_stub.ps1`  | All patterns combined  | 70–90 | 🔴 HIGH RISK |
| 6 | `06_eicar_test.com`       | EICAR standard test    | 0* / 60+ with VT API | 🔴 HIGH RISK (with VT) |
| 7 | `07_unicode_binary.bin`   | UTF-16LE encoded binary | 50–70 | 🔴 HIGH RISK |

> *EICAR scores near 0 without a VT API key since it has no suspicious strings by itself.
> With a VirusTotal API key it returns **100% detection rate** across all AV engines.

---

## What Each File Tests

### `01_clean_document.txt`
- Verifies the **baseline / clean path**
- Should produce zero IOCs in all categories
- Score: ~0 → `CLEAN / UNKNOWN` (green)

### `02_url_ip_embedded.txt`
- Tests **URL detection** (`https?://` regex)
- Tests **IP address detection** (`\d{1,3}(.\d{1,3}){3}` regex)
- Score: proportional to count of URLs and IPs found

### `03_registry_paths.reg`
- Tests **Windows registry path detection** (`HKEY_`, `SOFTWARE\`, `CurrentVersion`)
- Score: +2 per registry hit, capped at +10

### `04_suspicious_api_stub.txt`
- Tests **all 4 scoring categories at once**:
  - APIs: VirtualAlloc, CreateProcess, LoadLibrary, GetProcAddress, RegOpenKey, InternetOpen, connect, socket, recv, send, CryptEncrypt, ShellExecute
  - URLs (C2 servers)
  - IPs (hardcoded)
  - Registry persistence keys

### `05_powershell_stub.ps1`
- Real-world style malicious PS1 stub
- Triggers all string categories
- Best for end-to-end demo without a VT API key

### `06_eicar_test.com`
- **Standard antivirus test file** — safe, but detected by every AV engine
- Requires a **VirusTotal API key** to show true detection score
- The go-to file for testing the VT integration path

### `07_unicode_binary.bin`
- UTF-16LE encoded binary
- Tests the **unicode string extractor** path specifically
- Contains the same IOCs as file #4 but encoded as UTF-16LE

---

## How to Use

In your Streamlit app, upload any file from this folder via the **Malware Analysis** tab.

To test **VirusTotal integration**, provide your free API key from:
https://www.virustotal.com/gui/my-apikey

---
*Files are for educational and authorized security testing purposes only.*
