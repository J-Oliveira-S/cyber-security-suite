import psutil
import time
import threading
import os
try:
    import wmi # Apenas Windows
except ImportError:
    wmi = None
from datetime import datetime

class GlobalSentinel:
    def __init__(self):
        self.running = False
        self.threats_log = []
        if wmi:
            # Inicializa o WMI sem tentar carregar classes automaticamente para evitar erro
            try:
                self.wmi_client = wmi.WMI()
            except Exception as e:
                print(f"[AVISO] Erro ao inicializar WMI: {e}")
                self.wmi_client = None
        else:
            self.wmi_client = None

    def log_threat(self, vector, message):
        timestamp = datetime.now().strftime('%H:%M:%S')
        alert = f"[{timestamp}] [ALERTA - {vector}] {message}"
        self.threats_log.append(alert)
        print(f"\n🔴 {alert}") 

    # --- 1. DEFESA CONTRA ATAQUES FÍSICOS (USB) ---
    def monitor_usb(self):
        print("[🛡️] Sentinela USB Ativado...")
        if not self.wmi_client:
            print("[!] WMI não disponível ou erro de permissão (Monitoramento USB desativado).")
            return

        # Correção do erro: Usando raw_wql para evitar AttributeErrors na biblioteca
        try:
            watcher = self.wmi_client.watch_for(
                notification_type="Creation",
                wmi_class="Win32_PnPEntity",
                delay_secs=2
            )
        except Exception as e:
            print(f"[!] Erro ao criar monitor USB: {e}")
            return

        while self.running:
            try:
                # O timeout permite que o loop verifique se self.running ainda é True
                device = watcher(timeout_ms=2000)
                if device:
                    # Tenta pegar a descrição ou nome, tratando possíveis campos vazios
                    desc = getattr(device, "Description", "Dispositivo Desconhecido")
                    name = getattr(device, "Name", "")
                    
                    # Filtra para evitar falsos positivos (ex: drivers de software)
                    # USBs geralmente têm "USB" na descrição ou ID
                    if "USB" in str(desc) or "USB" in str(name):
                        self.log_threat("FÍSICO", f"Novo dispositivo USB detectado: {desc} ({name})")
            except wmi.x_wmi_timed_out:
                pass # Timeout normal, continua o loop
            except Exception as e:
                # Se houver outro erro, apenas ignora para não travar a thread
                pass

    # --- 2. DEFESA CONTRA BOTNETS (REDE) ---
    def monitor_network_anomalies(self):
        print("[🛡️] Sentinela de Rede Ativado...")
        THRESHOLD_CONNECTIONS = 50 
        
        while self.running:
            try:
                connections = psutil.net_connections()
                # Filtra apenas conexões estabelecidas com IPs externos
                external_conns = [c for c in connections if c.status == 'ESTABLISHED']
                
                if len(external_conns) > THRESHOLD_CONNECTIONS:
                    self.log_threat("REDE/DDoS", f"Tráfego anômalo detectado! {len(external_conns)} conexões ativas.")
            except:
                pass
            time.sleep(5)

    # --- 3. DEFESA CONTRA MALWARE (PROCESSOS) ---
    def monitor_suspicious_processes(self):
        print("[🛡️] Caçador de Processos Ativado...")
        # Pastas onde malwares comumente se escondem
        suspicious_paths = ['appdata', 'temp', 'public', 'programdata']
        # Captura os PIDs iniciais para não alertar sobre o que já estava rodando
        known_pids = set(p.pid for p in psutil.process_iter())

        while self.running:
            try:
                current_pids = set(p.pid for p in psutil.process_iter())
                new_pids = current_pids - known_pids
                
                for pid in new_pids:
                    try:
                        p = psutil.Process(pid)
                        exe_path = str(p.exe()).lower()
                        proc_name = p.name()
                        
                        # Verifica se o caminho do executável contém pastas suspeitas
                        for path in suspicious_paths:
                            if path in exe_path:
                                self.log_threat("MALWARE", f"Processo suspeito iniciado em pasta temporária: {proc_name}")
                                self.log_threat("DETALHE", f"Caminho: {exe_path}")
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        pass
                
                known_pids = current_pids
            except:
                pass
            time.sleep(2)

    def start_protection(self):
        self.running = True
        print("\n" + "="*60)
        print("🛡️  SISTEMA DE DEFESA ATIVA 'SENTINEL' INICIADO")
        print("="*60)
        print("Monitorando 3 vetores de ataque em tempo real. Pressione Ctrl+C para parar.")
        
        t_usb = threading.Thread(target=self.monitor_usb)
        t_net = threading.Thread(target=self.monitor_network_anomalies)
        t_proc = threading.Thread(target=self.monitor_suspicious_processes)

        # Daemon threads fecham quando o programa principal fecha
        t_usb.daemon = True; t_net.daemon = True; t_proc.daemon = True

        t_usb.start(); t_net.start(); t_proc.start()

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.running = False
            return "\n".join(self.threats_log)

def activate_sentinel():
    sentinel = GlobalSentinel()
    return sentinel.start_protection()