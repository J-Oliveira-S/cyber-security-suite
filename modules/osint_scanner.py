import dns.resolver
import logging
import socket
from datetime import datetime

# Configuração de Logs
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class OsintAuditor:
    def __init__(self, domain):
        self.domain = self._sanitize_domain(domain)
        self.results = []
        self.score = 100
    
    def _sanitize_domain(self, domain):
        """Limpa a entrada para evitar erros de execução."""
        domain = domain.strip().lower()
        if "://" in domain:
            domain = domain.split("://")[1]
        if "/" in domain:
            domain = domain.split("/")[0]
        return domain

    def check_mx_records(self):
        """Verifica se o domínio tem servidores de e-mail válidos."""
        try:
            records = dns.resolver.resolve(self.domain, 'MX')
            mx_list = [str(r.exchange) for r in records]
            self.results.append(f"[OK] Servidores de E-mail (MX) encontrados: {len(mx_list)}")
            return True
        except dns.resolver.NoAnswer:
            self.results.append("[X] CRÍTICO: Domínio não possui registros MX (Não recebe e-mails).")
            self.score -= 50
            return False
        except Exception as e:
            self.results.append(f"[!] Erro ao consultar MX: {str(e)}")
            return False

    def check_spf(self):
        """Verifica proteção contra falsificação de e-mail (SPF)."""
        try:
            records = dns.resolver.resolve(self.domain, 'TXT')
            spf_found = False
            for r in records:
                txt_record = r.to_text()
                if "v=spf1" in txt_record:
                    spf_found = True
                    if "-all" in txt_record:
                        self.results.append("[OK] SPF Configurado e Rígido (-all).")
                    elif "~all" in txt_record:
                        self.results.append("[!] ALERTA: SPF Configurado mas permissivo (~all).")
                        self.score -= 10
                    else:
                        self.results.append("[!] ALERTA: SPF Configurado mas inseguro (+all/?all).")
                        self.score -= 20
                    break
            
            if not spf_found:
                self.results.append("[X] FALHA: Registro SPF não encontrado (Risco alto de Spoofing).")
                self.score -= 30

        except Exception as e:
            self.results.append(f"[!] Erro na verificação SPF: {str(e)}")

    def check_dmarc(self):
        """Verifica política de rejeição de e-mails falsos (DMARC)."""
        try:
            dmarc_domain = f"_dmarc.{self.domain}"
            records = dns.resolver.resolve(dmarc_domain, 'TXT')
            dmarc_found = False
            for r in records:
                if "v=DMARC1" in r.to_text():
                    dmarc_found = True
                    self.results.append(f"[OK] DMARC Detectado: {r.to_text()[:40]}...")
            
            if not dmarc_found:
                self.results.append("[X] FALHA: DMARC Ausente. E-mails falsos podem não ser bloqueados.")
                self.score -= 20
        except dns.resolver.NXDOMAIN:
             self.results.append("[X] FALHA: Registro DMARC inexistente.")
             self.score -= 20
        except Exception as e:
            self.results.append(f"[!] Erro DMARC: {str(e)}")

    def run_full_scan(self):
        """Executa a auditoria completa com tratamento de falhas."""
        header = [
            "="*60,
            f"RELATÓRIO DE INTELIGÊNCIA E PROTEÇÃO DE E-MAIL (OSINT)",
            f"Alvo: {self.domain} | Data: {datetime.now().strftime('%d/%m/%Y %H:%M')}",
            "="*60
        ]
        
        # Sequência de execução blindada
        if self.check_mx_records():
            self.check_spf()
            self.check_dmarc()
        
        # Cálculo de nota final
        self.score = max(0, self.score)
        footer = [
            "-"*60,
            f"NOTA DE SEGURANÇA DE E-MAIL: {self.score}/100",
            "="*60
        ]
        
        if self.score < 100:
            footer.append("RECOMENDAÇÃO: Configurar SPF e DMARC para evitar phishing em nome da empresa.")

        return "\n".join(header + self.results + footer)

# Função de entrada para o main.py
def scan_email_leak(domain):
    auditor = OsintAuditor(domain)
    return auditor.run_full_scan()