import boto3
import os
from botocore.exceptions import NoCredentialsError, ClientError

# Tenta importar o YARA. Se falhar (erro de instalação), o programa continua rodando.
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

class CloudGuardian:
    def __init__(self):
        self.alerts = []

    def scan_aws_security_groups(self):
        """
        Verifica se há 'Portas da Morte' abertas na nuvem (0.0.0.0/0).
        Malwares abrem essas portas para exfiltrar dados.
        """
        self.alerts.append("[*] Iniciando varredura de perímetro AWS...")
        
        try:
            ec2 = boto3.client('ec2')
            sgs = ec2.describe_security_groups()

            for sg in sgs['SecurityGroups']:
                for permission in sg['IpPermissions']:
                    # Verifica portas críticas abertas para o mundo todo
                    if 'IpRanges' in permission:
                        for ip_range in permission['IpRanges']:
                            if ip_range['CidrIp'] == '0.0.0.0/0':
                                try:
                                    from_port = permission.get('FromPort', 'All')
                                    if from_port in [22, 3389, 21, 23]: # SSH, RDP, FTP, Telnet
                                        alert = f"[PERIGO] Grupo '{sg['GroupName']}' ({sg['GroupId']}) expõe porta {from_port} para a Internet inteira!"
                                        self.alerts.append(alert)
                                except:
                                    pass
            
            if len(self.alerts) == 1:
                self.alerts.append("[OK] Nenhum grupo de segurança crítico exposto detectado.")
                
        except NoCredentialsError:
            self.alerts.append("[ERRO] Credenciais AWS não encontradas. Configure o AWS CLI.")
        except Exception as e:
            self.alerts.append(f"[ERRO] Falha na varredura AWS: {str(e)}")

        return "\n".join(self.alerts)

class MalwareHunter:
    def __init__(self):
        if not YARA_AVAILABLE:
            self.rules = None
            return

        # Regras YARA para detecção comportamental
        self.rules_source = """
            rule Suspicious_Keylogger_Behavior {
                meta:
                    description = "Detecta chamadas de sistema comuns em keyloggers"
                    level = 3
                strings:
                    $api1 = "SetWindowsHookEx" nocase
                    $api2 = "GetAsyncKeyState" nocase
                    $api3 = "GetForegroundWindow" nocase
                    $str1 = "[Log keys]" nocase
                    $str2 = "keystrokes" nocase
                condition:
                    2 of ($api*) or any of ($str*)
            }

            rule Phishing_HTML_Pattern {
                meta:
                    description = "Detecta formulários falsos de login (Phishing local)"
                strings:
                    $form1 = "action=\\"http" nocase
                    $input1 = "type=\\"password\\"" nocase
                    $script1 = "document.cookie" nocase
                condition:
                    $form1 and $input1 and $script1
            }
        """
        try:
            self.rules = yara.compile(source=self.rules_source)
        except Exception as e:
            print(f"[AVISO] Erro ao compilar regras YARA: {e}")
            self.rules = None

    def scan_directory(self, path):
        """Escaneia arquivos em busca de assinaturas de malware."""
        results = []
        results.append(f"[*] Iniciando caça a malwares em: {path}")
        
        if not YARA_AVAILABLE:
            return "[AVISO] O módulo YARA não pode ser carregado.\n" \
                   "       Motivo: Falha na instalação da biblioteca 'yara-python' (Requer C++ Build Tools).\n" \
                   "       Ação: O restante do sistema funciona normalmente, mas o Malware Hunter está desativado."

        if not self.rules:
            return "[ERRO] Motor YARA não inicializado corretamente."

        for root, dirs, files in os.walk(path):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    matches = self.rules.match(file_path)
                    if matches:
                        for match in matches:
                            results.append(f"[ALERTA MALWARE] Arquivo: {file}\n    -> Regra detectada: {match.rule}")
                except Exception:
                    continue
        
        if len(results) == 1:
            results.append("[OK] Nenhuma ameaça conhecida detectada nas assinaturas atuais.")
            
        return "\n".join(results)

# Funções de interface para o main.py
def run_cloud_defense():
    guardian = CloudGuardian()
    return guardian.scan_aws_security_groups()

def run_malware_scan(path):
    hunter = MalwareHunter()
    return hunter.scan_directory(path)