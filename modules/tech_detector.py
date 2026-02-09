import requests
import socket
import json
from urllib.parse import urlparse

def detect_tech_and_host(url):
    # Higienização da URL
    url = url.strip()
    if not url.startswith("http"):
        url = "https://" + url
    
    domain = urlparse(url).netloc
    report = []
    
    report.append("="*60)
    report.append(f"RELATÓRIO DE RECONHECIMENTO (FINGERPRINTING)")
    report.append("="*60)
    report.append(f"Alvo: {domain}")

    # --- 1. DESCOBERTA DE HOSPEDAGEM (INFRAESTRUTURA) ---
    try:
        # Pega o IP real
        target_ip = socket.gethostbyname(domain)
        report.append(f"Endereço IP: {target_ip}")
        
        # Consulta API pública para saber o dono do IP (ISP/Hosting)
        # ip-api.com é gratuita para uso moderado
        geo_request = requests.get(f"http://ip-api.com/json/{target_ip}?fields=status,message,country,isp,org,as")
        geo_data = geo_request.json()
        
        if geo_data['status'] == 'success':
            report.append("-" * 60)
            report.append("INFRAESTRUTURA & HOSPEDAGEM:")
            report.append(f"[+] Provedor (ISP): {geo_data['isp']}")
            report.append(f"[+] Organização:    {geo_data['org']}")
            report.append(f"[+] ASN:            {geo_data['as']}")
            report.append(f"[+] País:           {geo_data['country']}")
            
            # Detecção de Nuvem baseada no nome
            org_lower = geo_data['isp'].lower()
            if "amazon" in org_lower or "aws" in org_lower:
                report.append("    -> CLOUD DETECTADA: AWS (Amazon Web Services)")
            elif "google" in org_lower:
                report.append("    -> CLOUD DETECTADA: Google Cloud Platform")
            elif "microsoft" in org_lower or "azure" in org_lower:
                report.append("    -> CLOUD DETECTADA: Microsoft Azure")
            elif "cloudflare" in org_lower:
                report.append("    -> WAF DETECTADO: O site está atrás do Cloudflare (IP Real oculto).")
        else:
            report.append("[!] Não foi possível identificar a hospedagem.")

    except Exception as e:
        report.append(f"[ERRO] Falha na resolução de DNS/IP: {str(e)}")

    # --- 2. DESCOBERTA DE TECNOLOGIA (APLICAÇÃO) ---
    report.append("-" * 60)
    report.append("TECNOLOGIAS DETECTADAS:")
    
    try:
        # Headers falsos para o servidor não bloquear
        fake_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36'
        }
        response = requests.get(url, headers=fake_headers, timeout=10, verify=False)
        
        # A) Análise de Cabeçalhos (Headers)
        headers = response.headers
        server = headers.get('Server', 'Oculto')
        powered_by = headers.get('X-Powered-By', 'Oculto')
        
        report.append(f"[+] Servidor Web:   {server}")
        if powered_by != 'Oculto':
            report.append(f"[+] Linguagem/Tech: {powered_by}")

        # B) Análise do Código Fonte (HTML)
        html_content = response.text.lower()
        techs_found = []

        # Assinaturas simples de tecnologias comuns
        signatures = {
            "WordPress": ["wp-content", "wp-includes", "yoast", "elementor"],
            "Joomla": ["/templates/", "joomla!"],
            "Drupal": ["drupal.org", "jquery.once.js"],
            "Shopify": ["shopify.com", "cdn.shopify.com"],
            "Wix": ["wix.com", "wix-code"],
            "Magento": ["mage/cookies", "varien_form"],
            "Bootstrap": ["bootstrap.min.css", "bootstrap.css"],
            "jQuery": ["jquery.min.js", "jquery.js"],
            "React": ["react-dom", "react.production.min.js"],
            "Vue.js": ["vue.min.js", "vue-router"],
            "Google Analytics": ["googletagmanager", "ua-"],
            "Cloudflare": ["cdn-cgi/trace"]
        }

        for tech, signs in signatures.items():
            for sign in signs:
                if sign in html_content:
                    techs_found.append(tech)
                    break # Se achou um sinal, já confirma a tech e pula pra próxima
        
        if techs_found:
            report.append(f"[+] Frameworks/CMS: {', '.join(techs_found)}")
        else:
            report.append("[!] Nenhuma tecnologia específica identificada no HTML (Site estático ou oculto).")

    except Exception as e:
        report.append(f"[ERRO] Falha ao analisar tecnologia web: {str(e)}")

    report.append("="*60)
    return "\n".join(report)