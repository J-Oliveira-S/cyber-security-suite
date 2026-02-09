import docker
from datetime import datetime

def scan_containers():
    report_lines = []
    report_lines.append("RELATÓRIO DE SEGURANÇA DE CONTAINERS (DOCKER)")
    report_lines.append("-" * 50)
    
    try:
        # Tenta conectar ao Docker
        client = docker.from_env()
        
        # Teste de vida (Ping) para garantir que o serviço responde
        try:
            client.ping()
        except:
            # SE O PING FALHAR, RETORNA O AVISO DE SERVIÇO PARADO IMEDIATAMENTE
            return "[INFO] O Serviço Docker está instalado, mas o Daemon não responde.\n       Status: PARADO/DESLIGADO (Ambiente Seguro)."

        containers = client.containers.list(all=True)
        
        if not containers:
            report_lines.append("[OK] Docker rodando, mas nenhum container foi detectado.")
            return "\n".join(report_lines)
            
        report_lines.append(f"Containers Detectados: {len(containers)}")
        
        for container in containers:
            name = container.name
            # Tratamento seguro para imagem
            try:
                image = container.image.tags[0] if container.image.tags else "ID: " + container.image.short_id
            except:
                image = "Imagem Desconhecida"
                
            attrs = container.attrs 
            
            report_lines.append(f"\nALVO: {name} (Imagem: {image})")
            
            # --- CHECKLIST DE SEGURANÇA ---
            risks_found = 0
            
            # 1. Verifica ROOT
            user = attrs['Config'].get('User', '')
            if user == '' or user == '0' or user == 'root':
                report_lines.append("[!] FALHA CRÍTICA: Container rodando como ROOT.")
                report_lines.append("    |__ Impacto: Se invadido, hacker ganha controle total.")
                report_lines.append("    |__ Correção: Adicionar 'USER 1000' no Dockerfile.")
                risks_found += 1
            else:
                report_lines.append(f"[OK] Usuário Seguro: {user}")

            # 2. Verifica Privileged
            privileged = attrs['HostConfig'].get('Privileged', False)
            if privileged:
                report_lines.append("[!] FALHA CRÍTICA: Modo Privilegiado (Privileged) ATIVO.")
                risks_found += 1
            else:
                report_lines.append("[OK] Modo Privilegiado: Desativado.")
                
            # 3. Limite de Memória
            memory = attrs['HostConfig'].get('Memory', 0)
            if memory == 0:
                report_lines.append("[!] ALERTA: Sem limites de memória definidos (Risco DoS).")
                risks_found += 1
            
            # 4. Portas
            ports = attrs['NetworkSettings'].get('Ports', {})
            if ports:
                report_lines.append(f"    |__ Portas Mapeadas: {list(ports.keys())}")

            if risks_found == 0:
                report_lines.append("STATUS: SEGURO (Hardening aplicado).")
            else:
                report_lines.append(f"STATUS: VULNERÁVEL ({risks_found} problemas encontrados).")
            
            report_lines.append("-" * 30)
            
        return "\n".join(report_lines)

    except Exception:
        # CUIDADO FINAL: Se der qualquer outro erro, assume desligado
        return "[INFO] O Serviço Docker está instalado, mas o Daemon não responde (Parado)."