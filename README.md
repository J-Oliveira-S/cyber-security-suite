# 🛡️ MermaidScanner (Cyber Security Suite)

Ferramenta modular de auditoria e defesa cibernética desenvolvida em Python. O projeto visa automatizar a detecção de vulnerabilidades, auditoria de nuvem e análise forense básica.

##  Funcionalidades (Módulos)

O sistema é dividido em módulos especializados:

* **🔍 Network & OSINT**
    * `network_scanner`: Varredura de portas e mapeamento de rede.
    * `osint_scanner`: Coleta de informações em fontes abertas.
    * `tech_detector`: Identificação de stack tecnológica.

* **☁️ Cloud & Infra**
    * `cloud_auditor` & `cloud_defense`: Auditoria de segurança em ambientes Cloud (AWS/Azure).
    * `server_audit`: Verificação de hardening em servidores.
    * `container_scan`: Análise de segurança em containers (Docker/K8s).

* **🛡️ Defesa & Simulação**
    * `phishing_sim`: Simulador de campanhas de phishing para conscientização.
    * `ad_scanner`: Verificação de segurança em Active Directory.
    * `global_defense`: Módulo de orquestração de defesa.

* **📊 Análise & Report**
    * `log_analyzer`: Análise automatizada de logs de eventos.
    * `social_forensics`: Forense em mídias sociais.
    * `report_manager`: Geração automática de relatórios.

## ⚙️ Instalação e Uso

1.  **Clone o repositório:**
    ```bash
    git clone [https://github.com/SEU_USUARIO/cyber-project.git](https://github.com/SEU_USUARIO/cyber-project.git)
    cd cyber-project
    ```

2.  **Ambiente Virtual:**
    ```bash
    python -m venv venv
    source venv/bin/activate  # Linux/Mac
    venv\Scripts\activate     # Windows
    ```

3.  **Instale as dependências:**
    ```bash
    pip install -r requirements.txt
    ```

4.  **Executar:**
    ```bash
    python main.py
    ```

## ⚠️ Aviso Legal
Esta ferramenta foi desenvolvida estritamente para fins educacionais e testes de segurança autorizados (Red Teaming / Blue Teaming). O uso indevido contra alvos sem permissão é ilegal.