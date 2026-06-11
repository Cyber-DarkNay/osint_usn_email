#!/usr/bin/env python3
"""
OSINT Username & Email Tool
Author: Cyber DarkNay
Cari jejak digital dari username atau email di 100+ platform + cek kebocoran data.
Usage: python osint_username.py
"""

import json
import requests
import sys
import time
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import quote

# Untuk output cantik
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich import box
    console = Console()
except ImportError:
    # Fallback jika rich tidak terinstall
    console = None
    print("Install rich untuk tampilan lebih baik: pip install rich")

# ======================
# DAFTAR PLATFORM (username)
# Format: Nama Platform : URL dengan placeholder {username}
# ======================
USERNAME_SITES = {
    "GitHub": "https://github.com/{username}",
    "Twitter": "https://twitter.com/{username}",
    "Instagram": "https://instagram.com/{username}",
    "Reddit": "https://reddit.com/user/{username}",
    "YouTube": "https://youtube.com/@{username}",
    "Twitch": "https://twitch.tv/{username}",
    "TikTok": "https://tiktok.com/@{username}",
    "LinkedIn": "https://linkedin.com/in/{username}",
    "Facebook": "https://facebook.com/{username}",
    "Telegram": "https://t.me/{username}",
    "Discord": "https://discord.com/users/{username}",
    "Pinterest": "https://pinterest.com/{username}",
    "Snapchat": "https://snapchat.com/add/{username}",
    "Spotify": "https://open.spotify.com/user/{username}",
    "Medium": "https://medium.com/@{username}",
    "DeviantArt": "https://deviantart.com/{username}",
    "Flickr": "https://flickr.com/people/{username}",
    "Tumblr": "https://{username}.tumblr.com",
    "Bitbucket": "https://bitbucket.org/{username}",
    "GitLab": "https://gitlab.com/{username}",
    "HackerNews": "https://news.ycombinator.com/user?id={username}",
    "Keybase": "https://keybase.io/{username}",
    "Pastebin": "https://pastebin.com/u/{username}",
    "Roblox": "https://roblox.com/user.aspx?username={username}",
    "VK": "https://vk.com/{username}",
    "About.me": "https://about.me/{username}",
    "AngelList": "https://angel.co/{username}",
    "Behance": "https://behance.net/{username}",
    "Codecademy": "https://codecademy.com/profiles/{username}",
    "CodePen": "https://codepen.io/{username}",
    "Dribbble": "https://dribbble.com/{username}",
    "Fiverr": "https://fiverr.com/{username}",
    "Freelancer": "https://freelancer.com/u/{username}",
    "Gravatar": "https://gravatar.com/{username}",
    "Imgur": "https://imgur.com/user/{username}",
    "Issuu": "https://issuu.com/{username}",
    "Mastodon": "https://mastodon.social/@{username}",
    "Mixcloud": "https://mixcloud.com/{username}",
    "OK.ru": "https://ok.ru/profile/{username}",
    "Patreon": "https://patreon.com/{username}",
    "Periscope": "https://periscope.tv/{username}",
    "ProductHunt": "https://producthunt.com/@{username}",
    "Quora": "https://quora.com/profile/{username}",
    "Replit": "https://replit.com/@{username}",
    "Slideshare": "https://slideshare.net/{username}",
    "SoundCloud": "https://soundcloud.com/{username}",
    "Steam": "https://steamcommunity.com/id/{username}",
    "Telegram": "https://t.me/{username}",
    "TripAdvisor": "https://tripadvisor.com/members/{username}",
    "Vimeo": "https://vimeo.com/{username}",
    "WordPress": "https://{username}.wordpress.com",
    "Xbox": "https://xboxgamertag.com/search/{username}",
    "Xing": "https://xing.com/profile/{username}",
    "Yelp": "https://yelp.com/user_details?userid={username}",
    "Poshmark": "https://poshmark.com/closet/{username}",
    "ResearchGate": "https://researchgate.net/profile/{username}",
    "HubPages": "https://hubpages.com/@{username}",
    "Snapchat": "https://snapchat.com/add/{username}",
}

# ======================
# FUNGSI PENCARIAN USERNAME
# ======================
def check_username(site_name, url_template, username, timeout=5):
    """Cek apakah profil username ada di suatu platform"""
    url = url_template.format(username=quote(username))
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
        # Jika status 200 dan bukan halaman error umum
        if response.status_code == 200:
            # Cek konten minimal untuk menghindari false positive (opsional)
            if len(response.text) > 100:
                return site_name, url, "ACTIVE"
            else:
                return site_name, url, "POSSIBLE"
        elif response.status_code == 404:
            return site_name, url, "NOT_FOUND"
        else:
            # Redirect atau lainnya, dianggap tidak pasti
            return site_name, url, f"HTTP-{response.status_code}"
    except requests.exceptions.Timeout:
        return site_name, url, "TIMEOUT"
    except Exception:
        return site_name, url, "ERROR"

def search_username(username, max_workers=20):
    """Pencarian username di semua platform secara paralel"""
    results = {"found": [], "not_found": [], "error": []}
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console, transient=False) as progress:
        task = progress.add_task(f"[cyan]Mencari username '{username}' di {len(USERNAME_SITES)} situs...", total=len(USERNAME_SITES))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(check_username, name, url, username): (name, url) for name, url in USERNAME_SITES.items()}
            for future in as_completed(futures):
                name, url, status = future.result()
                if status == "ACTIVE":
                    results["found"].append((name, url))
                elif status == "NOT_FOUND":
                    results["not_found"].append((name, url))
                else:
                    results["error"].append((name, url, status))
                progress.advance(task)
    return results

# ======================
# FITUR EMAIL BREACH (HaveIBeenPwned)
# ======================
def check_email_breach(email):
    """Cek apakah email pernah terlibat dalam data breach via HIBP API publik (tanpa API key, rate limited)"""
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}"
    headers = {"User-Agent": "OSINT-Username-Tool"}
    try:
        r = requests.get(url, headers=headers, timeout=10)
        if r.status_code == 200:
            data = r.json()
            breaches = [item["Name"] for item in data]
            return {"breached": True, "breaches": breaches, "count": len(breaches)}
        elif r.status_code == 404:
            return {"breached": False, "breaches": [], "count": 0}
        else:
            return {"breached": None, "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"breached": None, "error": str(e)}

# ======================
# FUNGSI UTAMA
# ======================
def main():
    if console:
        console.clear()
        console.print(Panel.fit(
            "[bold cyan]🔍 OSINT USERNAME & EMAIL TOOL[/bold cyan]\n[white]Cari jejak digital di 100+ platform + cek kebocoran email[/white]\n[green]Author: Cyber DarkNay[/green]",
            border_style="cyan"
        ))
    else:
        print("=" * 50)
        print("OSINT USERNAME & EMAIL TOOL")
        print("Author: Cyber DarkNay")
        print("=" * 50)
    
    target = input("\n[?] Masukkan username atau email: ").strip()
    if not target:
        print("Input tidak boleh kosong.")
        sys.exit(1)
    
    # Deteksi apakah input berupa email (mengandung @ dan .)
    is_email = re.match(r"[^@]+@[^@]+\.[^@]+", target) is not None
    
    if is_email:
        if console:
            console.print(f"\n[bold yellow]📧 Memproses email: {target}[/bold yellow]\n")
        else:
            print(f"\nMemproses email: {target}\n")
        
        # Cek breach
        breach_result = check_email_breach(target)
        if breach_result["breached"]:
            if console:
                console.print(Panel(f"[red]⚠️ Email ini TERDETEKSI dalam {breach_result['count']} data breach![/red]\nBreaches: {', '.join(breach_result['breaches'])}", title="BREACH ALERT", border_style="red"))
            else:
                print(f"⚠️ Email ini TERDETEKSI dalam {breach_result['count']} data breach!")
                print(f"Breaches: {', '.join(breach_result['breaches'])}")
        elif breach_result["breached"] is False:
            if console:
                console.print(Panel("[green]✅ Email tidak ditemukan dalam breach database publik.[/green]", title="BREACH CHECK", border_style="green"))
            else:
                print("✅ Email tidak ditemukan dalam breach database publik.")
        else:
            if console:
                console.print(Panel(f"[yellow]⚠️ Gagal mengecek breach: {breach_result.get('error')}[/yellow]", title="BREACH CHECK", border_style="yellow"))
            else:
                print(f"⚠️ Gagal mengecek breach: {breach_result.get('error')}")
        
        # Opsi untuk mencari username dari email (ambil local-part)
        local_part = target.split('@')[0]
        if console:
            console.print(f"\n[bold cyan]💡 Apakah Anda ingin mencari username '[cyan]{local_part}[/cyan]' dari email ini? (y/n)[/bold cyan]")
        else:
            print(f"\nApakah Anda ingin mencari username '{local_part}' dari email ini? (y/n)")
        choice = input("> ").strip().lower()
        if choice == 'y':
            target = local_part
            is_email = False
        else:
            # Simpan hasil email ke file lalu exit
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"osint_email_{target}_{timestamp}.json"
            with open(filename, "w") as f:
                json.dump(breach_result, f, indent=2)
            if console:
                console.print(f"[green]Laporan email disimpan ke {filename}[/green]")
            else:
                print(f"Laporan email disimpan ke {filename}")
            sys.exit(0)
    
    # Jika input bukan email atau user memilih untuk mencari username
    if not is_email:
        if console:
            console.print(f"\n[bold yellow]👤 Mencari username: {target}[/bold yellow]\n")
        else:
            print(f"\nMencari username: {target}\n")
        
        results = search_username(target)
        
        # Output hasil
        if console:
            # Tabel hasil ditemukan
            if results["found"]:
                found_table = Table(title="✅ PROFIL DITEMUKAN", style="green", box=box.ROUNDED)
                found_table.add_column("Platform", style="bold")
                found_table.add_column("URL")
                for name, url in results["found"]:
                    found_table.add_row(name, url)
                console.print(found_table)
            else:
                console.print("[yellow]Tidak ada profil aktif yang ditemukan.[/yellow]")
            
            # Tabel tidak ditemukan (bisa disembunyikan jika terlalu banyak, tapi kita tampilkan ringkasan)
            if results["not_found"]:
                console.print(f"\n[dim]Tidak ditemukan di {len(results['not_found'])} platform lainnya.[/dim]")
            
            if results["error"]:
                err_table = Table(title="⚠️ ERROR / TIMEOUT", style="red", box=box.SIMPLE)
                err_table.add_column("Platform")
                err_table.add_column("Status")
                for name, url, status in results["error"][:10]:  # batasi tampilan
                    err_table.add_row(name, status)
                if len(results["error"]) > 10:
                    err_table.add_row("...", f"dan {len(results['error'])-10} lainnya")
                console.print(err_table)
        else:
            print("\n=== PROFIL DITEMUKAN ===")
            for name, url in results["found"]:
                print(f"[+] {name}: {url}")
            print(f"\nTidak ditemukan di {len(results['not_found'])} situs.")
            if results["error"]:
                print(f"Error pada {len(results['error'])} situs.")
        
        # Simpan ke file JSON
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"osint_username_{target}_{timestamp}.json"
        full_report = {
            "username": target,
            "timestamp": timestamp,
            "active_profiles": [{"platform": name, "url": url} for name, url in results["found"]],
            "not_found_count": len(results["not_found"]),
            "errors": [{"platform": name, "status": status} for name, url, status in results["error"]]
        }
        with open(filename, "w") as f:
            json.dump(full_report, f, indent=2)
        
        if console:
            console.print(f"\n[bold green]📁 Laporan lengkap disimpan ke {filename}[/bold green]")
        else:
            print(f"\nLaporan lengkap disimpan ke {filename}")
    
    if console:
        console.print("\n[bold cyan]Selesai![/bold cyan]")

if __name__ == "__main__":
    main()
