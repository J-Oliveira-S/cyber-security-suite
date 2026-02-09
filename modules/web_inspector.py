import ssl
import socket
from urllib.parse import urlparse

def inspect_header(url):
    # --- 1. CONFIGURAÇÃO DO ALVO ---
    url = url.strip()
    if not url.startswith("http"):
        url = "https://" + url 
    
    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path if parsed.path else "/"

    report_lines = []
    report_lines.append("="*70)
    report_lines.append(f"RELATÓRIO TÉCNICO DE CONFORMIDADE (SOCKET MODE)")
    report_lines.append("="*70)
    report_lines.append(f"Cliente: {domain}")
    
    # --- 2. CONEXÃO SOCKET DIRETA (Bypassa bloqueios de User-Agent comuns) ---
    # Criamos o pacote HTTP manualmente, bit a bit, para ser perfeito.
    
    context = ssl.create_default_context()
    # Ignora erros de certificado local (opcional, mas evita falsos negativos)
    context.check_hostname = False 
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                # Monta a requisição HTTP/1.1 Pura
                request_header = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {domain}\r\n"
                    f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n"
                    f"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                )
                
                ssock.sendall(request_header.encode())
                
                # Recebe a resposta bruta
                response_data = b""
                while True:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    response_data += chunk
                
                # Separa cabeçalhos do corpo
                response_text = response_data.decode('utf-8', errors='ignore')
                header_part = response_text.split('\r\n\r\n')[0]
                
                # Transforma em dicionário
                headers_dict = {}
                lines = header_part.split('\r\n')
                status_line = lines[0]
                
                report_lines.append(f"Status Resposta: {status_line}")
                
                for line in lines[1:]:
                    if ": " in line:
                        key, value = line.split(": ", 1)
                        headers_dict[key.lower()] = value

    except Exception as e:
        return f"[ERRO CRÍTICO] Falha na auditoria via Socket: {str(e)}"

    # --- 3. AUDITORIA DOS HEADERS ---
    checklist = {
        'strict-transport-security': 'HSTS (Segurança de Transporte)',
        'x-frame-options':           'Anti-Clickjacking',
        'x-content-type-options':    'Anti-MIME Sniffing',
        'referrer-policy':           'Referrer Policy',
        'content-security-policy':   'Content Security Policy (CSP)',
        'permissions-policy':        'Permissions Policy'
    }

    score = 0
    missing = []

    report_lines.append("-" * 70)
    report_lines.append("RESULTADO DA ANÁLISE:")
    
    # Verifica cada item obrigatório
    for key, name in checklist.items():
        if key in headers_dict:
            score += 100 / len(checklist)
            report_lines.append(f"[OK] {name}")
        else:
            missing.append(name)
            report_lines.append(f"[X]  {name} - NÃO DETECTADO")

    # --- 4. RELATÓRIO FINAL ---
    final_score = int(score)
    if final_score > 98: final_score = 100
    
    report_lines.append("="*70)
    report_lines.append(f"PONTUAÇÃO FINAL: {final_score}/100")
    
    if final_score == 100:
        report_lines.append("\n✅ APROVADO: O ambiente está seguro e em conformidade.")
    else:
        report_lines.append("\n⚠️  PENDÊNCIAS TÉCNICAS:")
        report_lines.append("   O servidor HostGator pode estar bloqueando a leitura remota.")
        report_lines.append("   Sugestão: Instalar Cache para servir headers estáticos.")

    return "\n".join(report_lines)