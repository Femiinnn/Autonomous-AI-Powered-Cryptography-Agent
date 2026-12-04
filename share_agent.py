"""
Crypto CTF Agent - One-Click Public Link Sharing Engine
======================================================
Creates a secure public HTTPS link to share your agent with anyone
across the internet without installing third-party software, using standard SSH.
"""

import sys
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

def is_port_open(host='127.0.0.1', port=5000):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) == 0

def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def resolve_target_port():
    env_port = os.environ.get('FLASK_PORT')
    if env_port and env_port.isdigit():
        return int(env_port)
    if is_port_open('127.0.0.1', 5001):
        return 5001
    return 5000

def start_agent_if_needed(port=5000):
    if is_port_open('127.0.0.1', port):
        print(f"  [+] Crypto CTF Agent server is already running on port {port}.")
        return None
    print(f"  [*] Starting Crypto CTF Agent server (app.py) on port {port}...")
    app_py = Path(__file__).parent / "app.py"
    env = os.environ.copy()
    env['FLASK_PORT'] = str(port)
    env.setdefault('FLASK_DEBUG', 'false')
    proc = subprocess.Popen([sys.executable, str(app_py)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(15):
        if is_port_open('127.0.0.1', port):
            print(f"  [+] Server started successfully on port {port}.")
            return proc
        time.sleep(0.5)
    print(f"  [!] Warning: Port {port} did not become ready in 7 seconds.")
    return proc

def find_cloudflared():
    candidates = [
        shutil.which("cloudflared"),
        os.path.join(os.getenv("LOCALAPPDATA") or "", "CyberScopeTools", "cloudflared", "cloudflared.exe"),
        r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
        r"C:\Program Files\cloudflared\cloudflared.exe",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None

def main():
    print("=" * 70)
    print("   CRYPTO CTF AGENT - INSTANT PUBLIC SHARING LINK GENERATOR")
    print("=" * 70)

    port = resolve_target_port()
    server_proc = start_agent_if_needed(port)
    lan_ip = get_lan_ip()
    cf_bin = find_cloudflared()

    if cf_bin:
        print(f"\n  [*] Establishing Cloudflare Quick Tunnel to 127.0.0.1:{port}...")
        cmd = [cf_bin, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"]
        url_re = re.compile(r'(https://[a-zA-Z0-9\.\-]+\.trycloudflare\.com)')
    else:
        print(f"\n  [*] Establishing secure public HTTPS tunnel via SSH to 127.0.0.1:{port}...")
        cmd = [
            "ssh",
            "-o", "StrictHostKeyChecking=no",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-R", f"80:127.0.0.1:{port}",
            "nokey@localhost.run"
        ]
        url_re = re.compile(r'(https://[a-zA-Z0-9\.\-]+\.lhr\.life)')

    try:
        tunnel_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1
        )
    except Exception as e:
        print(f"  [!] Failed to execute tunnel command: {e}")
        return

    public_url = None
    seen_lines = []
    print("  [*] Waiting for public domain assignment...")

    while True:
        line = tunnel_proc.stdout.readline()
        if not line:
            if tunnel_proc.poll() is not None:
                break
            continue
        seen_lines.append(line.rstrip())
        match = url_re.search(line)
        if match:
            public_url = match.group(1)
            break

    if public_url:
        print("\n" + "=" * 70)
        print("   LINK GENERATED SUCCESSFULLY! GIVE THIS TO THE OTHER PERSON:")
        print("=" * 70)
        print(f"\n   Public Link (Accessible ANYWHERE in the world):")
        print(f"   --> {public_url}")
        print(f"\n   Local Wi-Fi Link (Same network / Wi-Fi):")
        print(f"   --> http://{lan_ip}:{port}")
        print(f"\n   Local Machine Link:")
        print(f"   --> http://localhost:{port}")
        print("=" * 70)
        print("\n   Keep this window open to maintain the link.")
        print("   Press Ctrl+C to close and disconnect the link.\n")

        try:
            # Keep draining stdout/stderr so OS pipe buffer never stalls the tunnel
            for _line in tunnel_proc.stdout:
                pass
            tunnel_proc.wait()
            print("  [!] Tunnel process exited.")
        except KeyboardInterrupt:
            print("\n  [*] Shutting down tunnel...")
            tunnel_proc.terminate()
            if server_proc:
                server_proc.terminate()
            print("  [+] Disconnected.")
    else:
        print("  [!] Could not parse tunnel URL. Tunnel output:")
        print("\n".join(seen_lines[-20:]))
        try:
            out, _ = tunnel_proc.communicate(timeout=3)
            if out:
                print(out)
        except Exception:
            pass

if __name__ == "__main__":
    main()
