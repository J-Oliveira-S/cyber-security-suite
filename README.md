# 🛡️ Cyber Security Suite

Ferramenta modular de auditoria e defesa cibernética desenvolvida em Python. 

**O Problema que Resolve:** Este projeto foi criado para centralizar e automatizar rotinas de Segurança da Informação, reduzindo o tempo de resposta a incidentes e otimizando a análise de infraestruturas (On-Premise e Cloud) através de varreduras ativas e passivas.

![Python Version](https://img.shields.io/badge/python-3.10%2B-blue?style=for-the-badge&logo=python)
![Architecture](https://img.shields.io/badge/architecture-modular-cyan?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)

## 🛠️ Stack Tecnológica & Habilidades Aplicadas
* **Linguagem Core:** Python
* **Segurança de Redes:** Port Scanning, Análise de SO, Identificação de Stack
* **Cloud & DevOps Security:** Auditoria em nuvem (AWS/Azure) e Scan em Containers (Docker/Kubernetes)
* **Engenharia Social & Forense:** OSINT (Inteligência de Fontes Abertas) e Simulação de Phishing
* **Governança:** Geração de relatórios automatizados para compliance

---

## 🚀 Funcionalidades (Módulos)

O sistema é dividido em módulos especializados para cobrir diversas frentes de segurança:

* **🔍 Network & OSINT**
    * `network_scanner`: Varredura de portas e mapeamento de rede.
    * `osint_scanner`: Coleta de informações em fontes abertas.
    * `tech_detector`: Identificação de stack tecnológica do alvo.

* **☁️ Cloud & Infra**
    * `cloud_auditor` & `cloud_defense`: Auditoria de segurança em ambientes Cloud (AWS/Azure).
    * `server_audit`: Verificação de hardening em servidores.
    * `container_scan`: Análise de segurança em containers (Docker/K8s).

* **🛡️ Defesa & Simulação**
    * `phishing_sim`: Simulador de campanhas de phishing para conscientização de usuários.
    * `ad_scanner`: Verificação de segurança em ambientes Active Directory.
    * `global_defense`: Módulo de orquestração de defesa ativa.

* **📊 Análise & Report**
    * `log_analyzer`: Análise automatizada de logs de eventos para detecção de anomalias.
    * `social_forensics`: Forense em mídias sociais.
    * `report_manager`: Geração automática de relatórios executivos de vulnerabilidades.

---

## ⚙️ Instalação e Uso

1. **Clone o repositório:**
   ```bash
   git clone [https://github.com/J-Oliveira-S/cyber-security-suite.git](https://github.com/J-Oliveira-S/cyber-security-suite.git)
   cd cyber-security-suite
Crie e ative o Ambiente Virtual:

Bash
python -m venv venv
# Linux/Mac:
source venv/bin/activate  
# Windows:
venv\Scripts\activate     
Instale as dependências:

Bash
pip install -r requirements.txt
Executar a aplicação:

Bash
python main.py
⚠️ Aviso Legal
Esta ferramenta foi desenvolvida estritamente para fins educacionais e testes de segurança autorizados (Red Teaming / Blue Teaming). O uso indevido contra alvos sem permissão expressa é estritamente ilegal e antiético.

Desenvolvido por Jonathan Oliveira dos Santos sob a marca independente Mermaid Code.
