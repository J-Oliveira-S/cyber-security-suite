import time
import os
import re

# Padrões de ataque comuns (Extensível para SQL Injection, XSS, etc.)
PATTERNS = {
    "SSH_BRUTE_FORCE": re.compile(r"Failed password for (invalid user )?(\w+) from (\d+\.\d+\.\d+\.\d+)"),
    "ROOT_FAILURE": re.compile(r"pam_unix.*: authentication failure;.*user=root"),
    "SUDO_ABUSE": re.compile(r"sudo:.*COMMAND=")
}

def follow(thefile):
    """
    Função geradora que age como o comando 'tail -f'.
    Lê o final do arquivo e espera por novas linhas.
    """
    thefile.seek(0, os.SEEK_END) # Vai para o final do arquivo
    
    while True:
        line = thefile.readline()
        if not line:
            time.sleep(0.1) # Dorme brevemente se não houver novas linhas
            continue
        yield line

def process_line(line):
    """Analisa uma única linha contra os padrões de ataque."""
    for alert_type, pattern in PATTERNS.items():
        match = pattern.search(line)
        if match:
            # AQUI entraria a automação: Enviar para API, Slack, Banco de Dados
            return f"[ALERTA: {alert_type}] Detalhes: {line.strip()}"
    return None

def start_monitoring(log_path):
    print(f"[*] Iniciando Agente de Defesa em: {log_path}")
    
    try:
        with open(log_path, 'r') as logfile:
            log_lines = follow(logfile)
            
            for line in log_lines:
                alert = process_line(line)
                if alert:
                    print(alert)
                    # Exemplo de resposta ativa (Bloqueio de IP - CUIDADO AO USAR)
                    # block_ip(extract_ip(alert)) 
                    
    except FileNotFoundError:
        print("[-] Erro: Arquivo de log não encontrado/acessível.")
    except KeyboardInterrupt:
        print("\n[*] Monitoramento encerrado.")

# Exemplo de uso (em um ambiente Linux real seria /var/log/auth.log)
# start_monitoring('/var/log/auth.log')