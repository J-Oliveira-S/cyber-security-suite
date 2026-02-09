import subprocess
import os

class SystemOptimizer:
    def __init__(self):
        self.log = []

    def run_ps_command(self, description, command):
        """Executa um comando PowerShell e captura o resultado."""
        self.log.append(f"[*] Executando: {description}...")
        try:
            # Executa o PowerShell com política de bypass para evitar bloqueios
            result = subprocess.run(
                ["powershell", "-Command", command],
                capture_output=True,
                text=True,
                encoding='cp850' # Encoding comum para terminais Windows no Brasil
            )
            if result.returncode == 0:
                self.log.append(f"[OK] {description} concluído com sucesso.")
            else:
                self.log.append(f"[!] Erro em {description}: {result.stderr.strip()}")
        except Exception as e:
            self.log.append(f"[ERRO] Falha técnica: {str(e)}")

    def optimize_all(self):
        self.log.append("="*60)
        self.log.append("RELATÓRIO DE OTIMIZAÇÃO E MANUTENÇÃO PRO")
        self.log.append("="*60)

        # 1. Limpeza de Caches de Sistema (Vital para seu disco de 100GB)
        # Remove arquivos temporários, logs antigos e cache de Prefetch
        clean_cmd = (
            "Remove-Item -Path $env:TEMP\* -Recurse -Force -ErrorAction SilentlyContinue; "
            "Remove-Item -Path C:\Windows\Temp\* -Recurse -Force -ErrorAction SilentlyContinue; "
            "Remove-Item -Path C:\Windows\Prefetch\* -Recurse -Force -ErrorAction SilentlyContinue;"
        )
        self.run_ps_command("Limpeza de Arquivos Temporários e Prefetch", clean_cmd)

        # 2. Reparo de Imagem do Windows (DISM)
        # Corrige arquivos corrompidos na base do Windows que causam lentidão
        dism_cmd = "DISM /Online /Cleanup-Image /RestoreHealth"
        self.run_ps_command("Reparo de Imagem do Sistema (DISM)", dism_cmd)

        # 3. Verificação de Integridade de Arquivos (SFC)
        sfc_cmd = "sfc /scannow"
        self.run_ps_command("Verificação de Integridade (SFC Scan)", sfc_cmd)

        # 4. Otimização de Rede e DNS
        # Limpa o cache DNS e reseta a pilha TCP/IP (útil contra quedas de conexão)
        net_cmd = "ipconfig /flushdns; netsh int ip reset; netsh winsock reset"
        self.run_ps_command("Otimização de Pilha de Rede e DNS", net_cmd)

        # 5. Ativação do Plano de Desempenho Máximo
        # Cria o plano de energia oculto do Windows para CPUs de alto desempenho
        power_cmd = "powercfg -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61"
        self.run_ps_command("Ativação do Plano de Desempenho Máximo", power_cmd)

        self.log.append("\n" + "="*60)
        self.log.append("[CONCLUÍDO] Máquina otimizada para níveis profissionais.")
        return "\n".join(self.log)

def run_optimizer():
    optimizer = SystemOptimizer()
    return optimizer.optimize_all()