<p align="center">
  <b>Terminal ChatGPT Cookie Checker &amp; Plan Sorter</b><br>
  Validate loginable ChatGPT cookies in parallel, detect subscription plans, and sort active accounts into plan folders — all from one <code>chatgpt</code> command.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/UI-Terminal-10A37F" alt="Terminal UI">
  <img src="https://img.shields.io/badge/Multi--Threaded-Fast-10A37F" alt="Multi-Threaded">
</p>

---

## ⚡ Quick Install

**Linux / macOS**
```sh
curl -fsSL https://raw.githubusercontent.com/sumitvoid/chatgpt-tools/main/install.sh | sh
```

**Windows (PowerShell)**
```powershell
wsl -e sh -c "curl -fsSL https://raw.githubusercontent.com/sumitvoid/chatgpt-tools/main/install.sh | sh"
```

**Start Using**
```sh
chatgpt
```

---

## 🚀 Usage

Drop your `.txt` / `.json` cookie files (Netscape, JSON, or raw `Cookie:` header) into `chatgpt-tools/cookies/`, then run:

```sh
chatgpt                     # Launch interactive terminal UI
chatgpt --auto              # Immediately check all cookies in cookies/
chatgpt --auto -w 32        # Run with 32 worker threads
chatgpt --auto --free-proxies  # Rotate free GitHub HTTP proxies
```

### Sorted Output Structure

Results are streamed in real time as cookies are checked:

```text
chatgpt-tools/
├── cookies/                  # Input cookie files
├── results/
│   ├── active/               # Only verified loginable cookies, sorted by plan
│   │   ├── chatgpt_free/
│   │   ├── chatgpt_go/
│   │   ├── chatgpt_plus/
│   │   ├── chatgpt_pro/
│   │   ├── chatgpt_team/
│   │   ├── chatgpt_enterprise/
│   │   └── chatgpt_edu/
│   ├── dead/                 # Expired, revoked, or non-loginable cookies
│   ├── active_accounts.txt
│   └── dead_accounts.txt
└── scripts/
    ├── run.py
    ├── check_chatgpt_cookies.py
    ├── proxy_pool.py
    └── test_check_chatgpt_cookies.py
```
