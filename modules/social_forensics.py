import re
import os

class SocialForensics:
    def __init__(self):
        # Dicionário de termos sensíveis para identificar riscos
        self.risk_keywords = {
            "Financeiro": [r"senha", r"cartão", r"cvv", r"pix", r"conta", r"banco"],
            "Segurança": [r"admin", r"login", r"acesso", r"vulnerabilidade", r"backup"],
            "Comportamental": [r"odeio", r"matar", r"roubar", r"vazar", r"segredo"]
        }

    def analyze_chat_export(self, file_path):
        """Analisa um ficheiro de texto (export de chat) em busca de riscos."""
        if not os.path.exists(file_path):
            return f"[ERRO] Ficheiro não encontrado: {file_path}"

        report = []
        report.append("="*60)
        report.append(f"RELATÓRIO DE ANÁLISE FORENSE SOCIAL")
        report.append("="*60)
        report.append(f"Ficheiro Analisado: {os.path.basename(file_path)}")
        
        findings = {}
        total_alerts = 0

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                
            for line_num, content in enumerate(lines, 1):
                for category, patterns in self.risk_keywords.items():
                    for pattern in patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            if category not in findings:
                                findings[category] = []
                            findings[category].append(f"Linha {line_num}: {content.strip()}")
                            total_alerts += 1

            if total_alerts > 0:
                for category, alerts in findings.items():
                    report.append(f"\n[!] RISCO DETETADO: {category}")
                    # Mostra os primeiros 3 alertas de cada categoria para não sobrecarregar
                    for a in alerts[:3]:
                        report.append(f"    -> {a}")
                    if len(alerts) > 3:
                        report.append(f"    (... e mais {len(alerts)-3} ocorrências)")
            else:
                report.append("\n[OK] Nenhuma palavra-chave de risco encontrada no conteúdo.")

        except Exception as e:
            return f"[ERRO] Falha ao processar ficheiro: {str(e)}"

        report.append("\n" + "="*60)
        return "\n".join(report)

def run_forensic_analysis(path):
    forensics = SocialForensics()
    return forensics.analyze_chat_export(path)