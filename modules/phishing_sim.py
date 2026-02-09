import json
import random
from datetime import datetime

class PhishingCampaignManager:
    def __init__(self, client_name):
        self.client = client_name
        self.campaign_id = f"CMP-{random.randint(1000,9999)}"
        self.templates = self._load_templates()

    def _load_templates(self):
        """Carrega templates de engenharia social testados."""
        return {
            "urgencia": {
                "subject": "Ação Necessária: Senha Expirando em 24h",
                "difficulty": "Fácil",
                "bias": "Medo/Urgência"
            },
            "beneficio": {
                "subject": "RH: Novo Plano de Benefícios Disponível",
                "difficulty": "Média",
                "bias": "Ganância/Curiosidade"
            },
            "autoridade": {
                "subject": "CEO: Solicitação de Transferência Urgente",
                "difficulty": "Difícil",
                "bias": "Obediência à Autoridade"
            }
        }

    def generate_plan(self):
        """Cria um plano de campanha estruturado para aprovação do cliente."""
        report = []
        report.append("="*60)
        report.append(f"PLANEJAMENTO DE CAMPANHA DE CONSCIENTIZAÇÃO (SIMULAÇÃO)")
        report.append("="*60)
        report.append(f"Cliente: {self.client}")
        report.append(f"Campaign ID: {self.campaign_id}")
        report.append(f"Data de Criação: {datetime.now().strftime('%d/%m/%Y')}")
        report.append("-" * 60)
        
        report.append("ESTRATÉGIA DE VETORES (TEMPLATES):")
        for key, data in self.templates.items():
            report.append(f"[ ] Vetor: {key.upper()}")
            report.append(f"    Assunto: {data['subject']}")
            report.append(f"    Gatilho Psicológico: {data['bias']}")
            report.append(f"    Nível de Dificuldade: {data['difficulty']}")
            report.append("-" * 30)

        report.append("\nPROTOCOLO DE SEGURANÇA E ÉTICA:")
        report.append("1. Domínios de envio devem ser whitelisted no firewall do cliente.")
        report.append("2. Nenhuma senha real será capturada (apenas o clique).")
        report.append("3. Página de destino conterá aviso educativo imediato.")
        report.append("4. Aprovação formal do CISO/Diretoria obrigatória antes do disparo.")
        
        report.append("="*60)
        report.append("STATUS: AGUARDANDO APROVAÇÃO PARA DISPARO")
        
        return "\n".join(report)

# Função de entrada para o main.py
def setup_phishing_campaign(target):
    if not target:
        return "[ERRO] Nome do cliente ou domínio alvo obrigatório."
    
    manager = PhishingCampaignManager(target)
    return manager.generate_plan()