import os
import sys
import shutil
import argparse
from datetime import datetime

# --- TENTATIVA DE IMPORTAR GERADOR DE PDF ---
try:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False
    print("[AVISO] Biblioteca 'fpdf2' não encontrada. Relatórios serão apenas em .TXT.")

# --- IMPORTAÇÃO DE MÓDULOS ---
try:
    from modules import (
        network_scanner, log_analyzer, web_inspector, container_scan, 
        cloud_auditor, ad_scanner, cyber_advisor, osint_scanner,    
        phishing_sim, cloud_defense, global_defense, tech_detector,    
        social_forensics, sys_optimizer, server_audit      
    )
except ImportError as e:
    print(f"\n[ERRO CRÍTICO] Falha ao importar módulos: {e}")
    sys.exit(1)

# --- MAPA DE TÍTULOS ---
REPORT_TITLES = {
    "full_scan": "RELATÓRIO DE AUDITORIA 360º (ENTERPRISE)",
    "network": "AUDITORIA DE VULNERABILIDADES DE REDE",
    "web_full": "RELATÓRIO DE BLINDAGEM WEB",
    "logs": "ANÁLISE DE LOGS (SIEM)",
    "docker": "SEGURANÇA DE CONTAINERS",
    "cloud_aws": "COMPLIANCE DE NUVEM (AWS)",
    "cloud_azure": "COMPLIANCE DE NUVEM (AZURE)",
    "cloud_gcp": "COMPLIANCE DE NUVEM (GCP)",
    "ad_check": "HEALTH CHECK: ACTIVE DIRECTORY",
    "advisor": "CONSULTORIA TÉCNICA",
    "osint": "INTELIGÊNCIA DE FONTES ABERTAS",
    "phishing": "SIMULAÇÃO DE PHISHING",
    "cloud_watch": "MONITORAMENTO DE PERÍMETRO",
    "malware": "VARREDURA DE AMEAÇAS",
    "sentinel": "RELATÓRIO DE DEFESA ATIVA",
    "forensics": "ANÁLISE FORENSE DIGITAL",
    "optimizer": "OTIMIZAÇÃO DE SISTEMA",
    "server_health": "DIAGNÓSTICO DE INFRAESTRUTURA",
    "auto": "RELATÓRIO AUTOMATIZADO"
}

if PDF_AVAILABLE:
    class TemplatePDF(FPDF):
        def __init__(self, report_title, **kwargs):
            super().__init__(**kwargs)
            self.report_title = report_title 

        def header(self):
            # 1. APLICA O TEMPLATE NO FUNDO
            template_path = 'template.png'
            if os.path.exists(template_path):
                self.image(template_path, x=0, y=0, w=210, h=297)
            else:
                self.set_fill_color(5, 5, 10)
                self.rect(0, 0, 210, 297, 'F')

            # 2. TÍTULO NO CABEÇALHO
            self.set_y(28) 
            self.set_font('Courier', 'B', 20) 
            self.set_text_color(255, 20, 147) # Rosa Neon
            self.cell(0, 10, self.report_title, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='C')
            
            # ID e Data
            self.set_y(38)
            self.set_font('Courier', '', 10)
            self.set_text_color(10, 240, 255) # Ciano
            report_id = datetime.now().strftime("%Y%m%d-%H%M")
            self.cell(0, 5, f'ID: {report_id} | CONFIDENCIAL', new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='C')

            # 3. DEFINE O INÍCIO DO CONTEÚDO
            self.set_y(65) 

        def footer(self):
            self.set_y(-18)
            self.set_font('Courier', '', 8)
            self.set_text_color(150, 150, 150) # Cinza claro
            
            year = datetime.now().year
            copyright_text = f"Copyright (c) {year} Mermaid Code Cyber Security. Todos os direitos reservados."
            self.cell(0, 5, copyright_text, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='C')
            
            self.set_text_color(10, 240, 255) 
            self.cell(0, 5, f'Página {self.page_no()}', align='C')

def generate_report(content, tipo_slug="geral", silent=False):
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    os.makedirs("reports", exist_ok=True)
    
    # 1. TXT
    try:
        with open(f"reports/{tipo_slug}_{timestamp}.txt", "w", encoding="utf-8") as f:
            f.write(content)
    except: pass

    # 2. PDF
    if PDF_AVAILABLE:
        try:
            titulo_oficial = REPORT_TITLES.get(tipo_slug, "RELATÓRIO TÉCNICO")
            pdf = TemplatePDF(report_title=titulo_oficial)
            pdf.add_page()
            pdf.set_font("Courier", size=8) 
            pdf.set_text_color(220, 250, 255) # Branco Gelo
            
            safe_content = content.encode('latin-1', 'replace').decode('latin-1')
            pdf.multi_cell(0, 5, safe_content)
            
            pdf_filename = f"reports/{tipo_slug}_{timestamp}.pdf"
            pdf.output(pdf_filename)
            
            if not silent: print(f"\n[SUCESSO] RELATÓRIO GERADO: {pdf_filename}")
        except Exception as e:
            if not silent: print(f"[ERRO] Falha no PDF: {e}")

# --- SCAN 360º (INTEGRADO) ---
def run_smart_scan():
    full_report = []
    print("\n[*] INICIANDO PROTOCOLO MERMAID 360º (ENTERPRISE)...")
    
    # 1. SERVIDOR
    print("   [1/5] Auditando Infraestrutura & Endpoint...")
    full_report.append("=== 1. DIAGNÓSTICO DE INFRAESTRUTURA & ENDPOINT ===")
    full_report.append(server_audit.audit_server_health())
    full_report.append("\n" + "-"*40 + "\n")

    # 2. REDE
    print("   [2/5] Mapeando Portas e Verificando Firewall...")
    target_ip = "127.0.0.1" 
    scan_result = network_scanner.scan_network(target_ip)
    
    full_report.append("\n\n") 
    full_report.append(f"=== 2. AUDITORIA DE REDE LOCAL ({target_ip}) ===")
    full_report.append(scan_result)
    full_report.append("\n" + "-"*40 + "\n")

    # 3. DOCKER
    print("   [3/5] Verificando Containers...")
    if shutil.which("docker"):
        full_report.append("=== 3. SEGURANÇA DE CONTAINERS (DOCKER) ===")
        try:
            # O container_scan agora retorna o texto correto (INFO ou Relatório)
            # Não dependemos mais do 'except' aqui para mudar a mensagem
            full_report.append(container_scan.scan_containers())
        except Exception:
            # Fallback final apenas se o script python quebrar
            full_report.append("[INFO] Serviço Docker instalado, mas não foi possível carregar o módulo.")
    else:
        full_report.append("=== 3. SEGURANÇA DE CONTAINERS ===")
        full_report.append("[INFO] Docker Runtime não instalado. (Audit Skipped)")
    full_report.append("\n" + "-"*40 + "\n")

    # 4. MULTI-CLOUD
    print("   [4/5] Auditando Conexões de Nuvem...")
    full_report.append("=== 4. AUDITORIA MULTI-CLOUD (COMPLIANCE) ===")
    
    # AWS
    try:
        import boto3
        boto3.client('s3').list_buckets()
        full_report.append("[AWS] Conexão detectada. Iniciando scan...")
        full_report.append(cloud_auditor.scan_clouds("aws"))
    except:
        full_report.append("[AWS] Nenhuma credencial ativa encontrada.")
    
    # Azure / GCP
    if shutil.which("az"): full_report.append("[AZURE] CLI detectada.")
    else: full_report.append("[AZURE] CLI não instalada.")
    
    if shutil.which("gcloud"): full_report.append("[GCP] SDK detectado.")
    else: full_report.append("[GCP] SDK não instalado.")
    
    full_report.append("\n" + "-"*40 + "\n")

    # 5. RESUMO
    full_report.append("=== 5. CONCLUSÃO TÉCNICA ===")
    full_report.append("Auditoria concluída. Se houver comandos de 'CORREÇÃO' acima, execute-os como Admin.")

    print("[*] Scan 360º Concluído.")
    return "\n".join(full_report)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=['network', 'web', 'osint', 'server', 'full'])
    parser.add_argument('--target')
    args = parser.parse_args()

    if args.mode:
        final_output, tipo = "", "auto"
        if args.mode == 'full': final_output = run_smart_scan(); tipo = "full_scan"
        elif args.mode == 'server': final_output = server_audit.audit_server_health(); tipo = "server_health"
        elif not args.target and args.mode != 'full': sys.exit(1)
        elif args.mode == 'network': final_output = network_scanner.scan_network(args.target); tipo = "network"
        elif args.mode == 'web': final_output = tech_detector.detect_tech_and_host(args.target) + "\n\n" + web_inspector.inspect_header(args.target); tipo = "web_full"
        elif args.mode == 'osint': final_output = osint_scanner.scan_email_leak(args.target); tipo = "osint"
        
        if final_output: generate_report(final_output, tipo, silent=True)
        sys.exit(0)

    # --- MENU PRINCIPAL ---
    try:
        while True:
            os.system('cls' if os.name == 'nt' else 'clear')
            print("\n\033[96m" + "="*60) 
            print("\033[95m    M E R M A I D   C O D E   C Y B E R   S E C U R I T Y") 
            print("\033[96m" + "="*60 + "\033[0m")
            
            print("\n   [99]  >>> SCAN 360º (TOTAL AUTOMÁTICO) <<<")
            print("-" * 60)
            
            print("[1] Rede (Socket Scan)        [2] Web Blindada Full")
            print("[3] Análise de Logs SIEM      [4] Docker Security")
            print("[5] Cloud Audit (AWS/Az/GCP)  [6] Active Directory Check")
            print("[7] Cyber Advisor (IA)        [8] OSINT & Vazamentos")
            print("[9] Phishing Planner          [10] Cloud Watchdog")
            print("[11] Malware Hunter           [12] EDR Sentinel")
            print("[14] Forense de Chat          [15] Otimizar PC")
            print("[16] Saúde do Servidor")
            print("\n[0] Sair")
            print("\033[96m" + "-" * 60 + "\033[0m")

            try:
                choice = input("\033[95m> OPÇÃO: \033[0m").strip()
            except KeyboardInterrupt:
                print("\n\n[!] Saindo...")
                sys.exit(0)

            final_output, tipo = "", "audit"

            if choice == '0': 
                print("\n[!] Encerrando...")
                break
            elif choice == '99': final_output = run_smart_scan(); tipo = "full_scan"
            elif choice == '1': t = input("IP: "); final_output = network_scanner.scan_network(t); tipo="network"
            elif choice == '2': u = input("URL: "); final_output = tech_detector.detect_tech_and_host(u) + "\n\n" + web_inspector.inspect_header(u); tipo="web_full"
            elif choice == '3': p = input("Log: "); final_output = log_analyzer.analyze_logs(p); tipo="logs"
            elif choice == '4': final_output = container_scan.scan_containers(); tipo="docker"
            elif choice == '5': p = input("Cloud: "); final_output = cloud_auditor.scan_clouds(p); tipo=f"cloud_{p}"
            elif choice == '6': i = input("IP: "); final_output = ad_scanner.scan_ad(i); tipo="ad_check"
            elif choice == '7': final_output = cyber_advisor.advisor_menu(); tipo="advisor"
            elif choice == '8': d = input("Domínio: "); final_output = osint_scanner.scan_email_leak(d); tipo="osint"
            elif choice == '9': c = input("Cliente: "); final_output = phishing_sim.setup_phishing_campaign(c); tipo="phishing"
            elif choice == '10': final_output = cloud_defense.run_cloud_defense(); tipo="cloud_watch"
            elif choice == '11': p = input("Pasta: "); final_output = cloud_defense.run_malware_scan(p); tipo="malware"
            elif choice == '12': 
                try: final_output = global_defense.activate_sentinel()
                except: continue
            elif choice == '14': p = input("Chat: "); final_output = social_forensics.run_forensic_analysis(p); tipo="forensics"
            elif choice == '15': final_output = sys_optimizer.run_optimizer(); tipo="optimizer"
            elif choice == '16': final_output = server_audit.audit_server_health(); tipo="server_health"

            if final_output:
                print("\n" + "="*60)
                print("[ANÁLISE CONCLUÍDA]")
                save = input("\n\033[95mGerar PDF? (S/n): \033[0m").lower()
                if save == 's' or save == '': generate_report(final_output, tipo)
            
            try:
                input("\nEnter...")
            except KeyboardInterrupt:
                print("\n\n[!] Saindo...")
                sys.exit(0)

    except KeyboardInterrupt:
        print("\n\n[!] Interrupção forçada. Encerrando Mermaid Code Systems.")
        sys.exit(0)

if __name__ == "__main__":
    main()