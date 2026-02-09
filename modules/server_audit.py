import platform
import psutil
import subprocess
import os

def run_powershell(cmd):
    """Executa comandos PowerShell forçando encoding UTF-8 para evitar caracteres estranhos."""
    try:
        # Força o console a usar UTF-8 antes de rodar o comando
        full_cmd = f"$OutputEncoding = [console]::InputEncoding = [console]::OutputEncoding = New-Object System.Text.UTF8Encoding; {cmd}"
        
        result = subprocess.run(
            ["powershell", "-Command", full_cmd], 
            capture_output=True, 
            text=True, 
            encoding='utf-8', # Força leitura em UTF-8
            creationflags=0x08000000 if os.name == 'nt' else 0
        )
        return result.stdout.strip()
    except:
        return "N/A"

def audit_server_health():
    report = []
    report.append("="*60)
    report.append("DIAGNÓSTICO PROFUNDO DE INFRAESTRUTURA & ENDPOINT")
    report.append("="*60)
    
    # 1. HARDWARE E SISTEMA
    uname = platform.uname()
    report.append(f"OS: {uname.system} {uname.release} ({uname.version})")
    report.append(f"Hostname: {uname.node}")
    
    # 2. DISCO
    report.append("-" * 60)
    report.append("ARMAZENAMENTO:")
    for part in psutil.disk_partitions():
        try:
            if 'cdrom' in part.opts or part.fstype == '': continue
            usage = psutil.disk_usage(part.mountpoint)
            free_gb = round(usage.free / (1024**3), 2)
            percent = usage.percent
            status = "[ALERTA]" if percent > 90 else "[OK]"
            report.append(f"{status} {part.device} ({part.fstype}): {percent}% usado ({free_gb} GB Livres)")
        except: pass

    # 3. RAM
    mem = psutil.virtual_memory()
    report.append(f"RAM Total: {round(mem.total / (1024**3), 1)} GB | Em uso: {mem.percent}%")

    # 4. SEGURANÇA
    report.append("-" * 60)
    report.append("POSTURA DE SEGURANÇA (ENDPOINT):")
    
    fw = run_powershell("Get-NetFirewallProfile | Where-Object {$_.Enabled -eq 'True'} | Select-Object -ExpandProperty Name")
    if fw:
        report.append(f"[OK] Firewall do Windows Ativo: {fw.replace('\n', ', ')}")
    else:
        report.append("[PERIGO] O Firewall do Windows parece estar DESATIVADO.")

    av = run_powershell("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object -ExpandProperty displayName")
    if av:
        report.append(f"[OK] Antivírus Detectado: {av}")
    else:
        report.append("[ALERTA] Nenhum Antivírus reconhecido encontrado.")

    # 5. INVENTÁRIO DE SOFTWARE (Melhorado)
    report.append("-" * 60)
    report.append("SOFTWARES INSTALADOS (Amostra):")
    # Comando otimizado para pegar nome limpo
    softs = run_powershell('Get-ItemProperty HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object -ExpandProperty DisplayName -ErrorAction SilentlyContinue | Select-Object -First 15')
    
    if softs:
        lines = [line.strip() for line in softs.split('\n') if line.strip()]
        for s in lines:
            # Filtra caracteres bugados comuns
            clean_name = s.encode('ascii', 'ignore').decode() # Remove caracteres não-ascii forçadamente se falhar
            if len(clean_name) > 3:
                report.append(f" - {clean_name}")
    else:
        report.append(" (Lista de softwares indisponível ou vazia)")

    # 6. WI-FI
    report.append("-" * 60)
    report.append("REDES WI-FI SALVAS:")
    wifis = run_powershell("netsh wlan show profiles")
    if "User Profile" in wifis:
        profiles = [line.split(":")[1].strip() for line in wifis.split('\n') if "User Profile" in line]
        report.append(f"Detectadas {len(profiles)} redes salvas.")
        if len(profiles) > 0:
            report.append(f"Exemplos: {', '.join(profiles[:5])}")
    else:
        report.append("Nenhuma rede Wi-Fi salva.")

    return "\n".join(report)