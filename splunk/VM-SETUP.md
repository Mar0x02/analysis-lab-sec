# Lab VM setup: Ubuntu Server + Splunk (Windows host, 8GB RAM)

Target: VirtualBox on a Windows laptop with 8GB total RAM. Allocation used below:
**VM: 4GB RAM / 2 vCPU / 40GB disk (dynamic)** — leaves ~4GB for Windows itself.

## 1. Install VirtualBox (skip if already installed)
Download & run the Windows installer from https://www.virtualbox.org/wiki/Downloads.

## 2. Download Ubuntu Server ISO
https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso (~3.8GB)

## 3. Create the VM
- New VM → Type: Linux, Version: Ubuntu (64-bit)
- Memory: **4096 MB**
- CPU: **2 cores** (Settings → System → Processor)
- Disk: 40GB, VDI, **dynamically allocated**
- Settings → System → Acceleration: enable nested VT-x/AMD-V (should be on by default)
- Settings → Network → Adapter 1: NAT, then **Port Forwarding** (Advanced), add rules:

  | Name | Protocol | Host IP | Host Port | Guest IP | Guest Port |
  |---|---|---|---|---|---|
  | ssh | TCP | 127.0.0.1 | 2222 | | 22 |
  | splunkweb | TCP | 127.0.0.1 | 8000 | | 8000 |

  This lets you `ssh` and browse `localhost:8000` from Windows directly, no need to
  work inside the VirtualBox console window.

## 4. Install Ubuntu
- Settings → Storage → attach the ISO to the optical drive.
- Boot the VM, run through the installer (minimal install is fine).
- **Enable OpenSSH server** when the installer asks (makes step 5 possible).
- After install finishes, remove the ISO (Settings → Storage) and reboot.

## 5. Connect from Windows
From PowerShell / Windows Terminal:
```
ssh -p 2222 <your-username>@127.0.0.1
```

## 6. Install Splunk
```bash
sudo apt update
wget -O splunk.deb "https://download.splunk.com/products/splunk/releases/10.6.2.5/linux/splunk-10.6.2.5-b07ce3b48d58-linux-amd64.deb"
sudo dpkg -i splunk.deb
sudo /opt/splunk/bin/splunk start --accept-license
```
`splunk start` prompts you to set the admin username/password interactively on first run.

> If `wget` gives you an HTML login page instead of the `.deb`, Splunk's CDN is
> gating that link behind a browser login. Create a free account at splunk.com,
> download the same `.deb` manually from Windows via browser, then copy it into the
> VM with `scp -P 2222 splunk.deb <user>@127.0.0.1:~`.

## 7. Open it
Browser on Windows → `http://localhost:8000`, log in with the admin account you just set.

## 8. Get a dataset in
```bash
sudo apt install -y git
git clone https://github.com/splunk/attack_data.git
```
Pick one technique's dataset under `attack_data/datasets/`, upload it via
Settings → Add Data in the Splunk UI (into its own index, not `main`).

---
**Note:** license — Splunk starts as a 60-day full Enterprise trial (500MB/day index
limit), then auto-drops to Splunk Free (same 500MB/day limit, fewer features). Fine
for this lab either way, no payment needed.
