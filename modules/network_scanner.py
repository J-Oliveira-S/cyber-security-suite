# ARQUIVO: modules/network_scanner.py
import socket
import threading
import subprocess
import os
from datetime import datetime

# Dicionário de Portas e Riscos
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
    80: "HTTP", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy"
}

# Dicionário de Comandos de Correção (O software ensina o consultor)
FIX_COMMANDS = {
    445: "New-NetFirewallRule -DisplayName 'Block SMB 445' -Direction Inbound -LocalPort 445 -Protocol TCP -Action Block",
    135: "New-NetFirewallRule -DisplayName 'Block RPC 135' -Direction Inbound -LocalPort 135 -Protocol TCP -Action Block",
    3389: "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -name 'fDenyTSConnections' -value 1",
    8080: "Stop-Process -Id <PID> -Force (Use 'netstat -ano | findstr 8080' para achar o PID)"
}

def check_firewall_rule(port):
    """Verifica se existe regra de bloqueio ativa no Windows Firewall para a porta."""
    if os.name != 'nt': return False
    try:
        # Busca regras de bloqueio (Action=2 é Block) para a porta específica
        cmd = f"Get-NetFirewallPortFilter | Where-Object {{ $_.LocalPort -eq {port} }} | Get-NetFirewallRule | Where-Object {{ $_.Action -eq 'Block' -and $_.Enabled -eq 'True' }}"
        result = subprocess.run(["powershell", "-Command", cmd], capture_output=True, text=True, creationflags=0x08000000)
        if result.stdout.strip():
            return True
    except:
        pass
    return False

def scan_port(target, port, results):
    """Testa a porta e verifica a blindagem."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        result = s.connect_ex((target, port))
        
        if result == 0:
            service = COMMON_PORTS.get(port, "Serviço Desconhecido")
            
            # --- INTELIGÊNCIA: Checa se o Firewall está protegendo ---
            is_blocked = check_firewall_rule(port)
            
            if is_blocked:
                # SUCESSO: O consultor aplicou a correção
                results.append(f"[BLINDADO] Porta {port} ({service}) detectada, mas BLOQUEADA pelo Firewall.")
            else:
                # PERIGO: Precisa corrigir
                fix = FIX_COMMANDS.get(port, "Verificar manual de defesa.")
                results.append(f"[!] PORTA {port} ABERTA: {service}|CORRECAO: {fix}")
                
        s.close()
    except:
        pass

def scan_network(target):
    if not target or target == "localhost": target = "127.0.0.1"
    
    output = []
    output.append(f"AUDITORIA DE REDE (SMART SCAN) - ALVO: {target}")
    output.append("-" * 60)
    
    open_ports = []
    threads = []
    
    # Portas críticas para escanear
    ports_to_scan = list(COMMON_PORTS.keys()) + [8000, 8008, 8443]
    ports_to_scan = sorted(list(set(ports_to_scan)))

    for port in ports_to_scan:
        t = threading.Thread(target=scan_port, args=(target, port, open_ports))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()
        
    if open_ports:
        # Separa o joio do trigo
        perigos = [p for p in open_ports if "[!]" in p]
        protegidos = [p for p in open_ports if "[BLINDADO]" in p]
        
        if perigos:
            output.append("[VULNERABILIDADES ATIVAS - AÇÃO NECESSÁRIA]")
            for p in perigos: 
                parts = p.split("|CORRECAO: ")
                msg = parts[0]
                cmd = parts[1] if len(parts) > 1 else ""
                output.append(msg)
                if cmd:
                    output.append(f"    |_ Comando de Cura: {cmd}")
            
        if protegidos:
            if perigos: output.append("\n")
            output.append("[HARDENING CONFIRMADO - PORTAS SEGURAS]")
            for p in protegidos: output.append(p)
            
        if not perigos and not protegidos:
            output.append("[OK] Nenhuma porta padrão detectada.")
    else:
        output.append("[OK] Rede Limpa. Nenhuma porta crítica aberta.")
        
    return "\n".join(output)