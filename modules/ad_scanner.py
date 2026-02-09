from ldap3 import Server, Connection, ALL, NTLM
import socket

def scan_ad(domain_ip):
    report = []
    report.append("="*60)
    report.append(f"AUDITORIA ACTIVE DIRECTORY (LDAP)")
    report.append("="*60)
    
    try:
        # 1. Verifica porta LDAP (389) e LDAPS (636)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        result = sock.connect_ex((domain_ip, 389))
        if result == 0:
            report.append("[OK] Porta LDAP (389) aberta.")
        else:
            report.append("[!] ERRO: Porta LDAP (389) fechada ou filtrada.")
            return "\n".join(report) # Aborta se não tem porta
        sock.close()

        # 2. Tenta Conexão Anônima (Falha Clássica)
        server = Server(domain_ip, get_info=ALL)
        try:
            conn = Connection(server, auto_bind=True)
            report.append("[!!!] CRÍTICO: O servidor permite 'Anonymous Bind' (Acesso sem senha).")
            report.append(f"    Info do Dominio: {server.info}")
        except Exception:
            report.append("[OK] Anonymous Bind bloqueado (Seguro).")

        # 3. Dica de hardening
        report.append("-" * 60)
        report.append("DICAS DE HARDENING PARA AD:")
        report.append("1. Desative NTLMv1 (Inseguro).")
        report.append("2. Habilite 'SMB Signing' para evitar Relay Attacks.")
        report.append("3. Use LAPS para gerenciar senhas de admin local.")

        return "\n".join(report)

    except Exception as e:
        return f"[ERRO] Falha ao conectar no AD: {str(e)}"