import boto3
from botocore.exceptions import ClientError, NoCredentialsError
# Importações Azure (Requer pip install azure-identity azure-mgmt-storage)
try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.storage import StorageManagementClient
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False
# Importações Google (Requer pip install google-cloud-storage)
try:
    from google.cloud import storage as gcp_storage
    GOOGLE_AVAILABLE = True
except ImportError:
    GOOGLE_AVAILABLE = False

def scan_clouds(provider):
    report = []
    report.append("="*60)
    report.append(f"AUDITORIA DE NUVEM: {provider.upper()}")
    report.append("="*60)

    if provider == 'aws':
        report.append(_scan_aws())
    elif provider == 'azure':
        report.append(_scan_azure())
    elif provider == 'gcp':
        report.append(_scan_gcp())
    else:
        report.append("[ERRO] Provedor desconhecido.")
        
    return "\n".join(report)

def _scan_aws():
    try:
        s3 = boto3.client('s3')
        buckets = s3.list_buckets()['Buckets']
        res = [f"AWS: Encontrados {len(buckets)} Buckets S3."]
        for b in buckets:
            try:
                # Verifica bloqueio público
                pab = s3.get_public_access_block(Bucket=b['Name'])
                conf = pab['PublicAccessBlockConfiguration']
                if conf['BlockPublicAcls'] and conf['BlockPublicPolicy']:
                    res.append(f"[OK] {b['Name']}: Bloqueio Público Ativo.")
                else:
                    res.append(f"[!] PERIGO AWS: {b['Name']} pode estar exposto.")
            except ClientError:
                res.append(f"[!] PERIGO AWS: {b['Name']} sem configuração de bloqueio (Default Old).")
        return "\n".join(res)
    except NoCredentialsError:
        return "[AWS] Credenciais não encontradas. Configure 'aws configure'."
    except Exception as e:
        return f"[AWS] Erro: {str(e)}"

def _scan_azure():
    if not AZURE_AVAILABLE:
        return "[AZURE] Bibliotecas não instaladas. Rode: pip install azure-identity azure-mgmt-storage"
    
    try:
        # Tenta usar credenciais do ambiente (az login)
        credential = DefaultAzureCredential()
        # Nota: Em um script real, você precisaria do Subscription ID
        subscription_id = os.getenv("AZURE_SUBSCRIPTION_ID")
        if not subscription_id:
            return "[AZURE] 'AZURE_SUBSCRIPTION_ID' não definido nas variáveis de ambiente."
            
        storage_client = StorageManagementClient(credential, subscription_id)
        accounts = storage_client.storage_accounts.list()
        
        res = ["\n--- AZURE STORAGE ACCOUNTS ---"]
        for account in accounts:
            res.append(f"Conta: {account.name} | Local: {account.location}")
            if account.allow_blob_public_access:
                res.append(f"[!] PERIGO AZURE: Acesso público a Blobs PERMITIDO em {account.name}.")
            else:
                res.append(f"[OK] Acesso público bloqueado.")
        return "\n".join(res)
    except Exception as e:
        return f"\n[AZURE] Erro de conexão (Você rodou 'az login'?): {str(e)}"

def _scan_gcp():
    if not GOOGLE_AVAILABLE:
        return "[GCP] Biblioteca não instalada. Rode: pip install google-cloud-storage"
    try:
        # Busca credenciais json do ambiente
        client = gcp_storage.Client()
        buckets = list(client.list_buckets())
        res = [f"\n--- GCP BUCKETS ({len(buckets)}) ---"]
        for bucket in buckets:
            iam = bucket.get_iam_policy()
            public = any(binding['role'] == 'roles/storage.objectViewer' and 'allUsers' in binding['members'] for binding in iam.bindings)
            if public:
                res.append(f"[!] PERIGO GCP: Bucket {bucket.name} está PÚBLICO para internet.")
            else:
                res.append(f"[OK] Bucket {bucket.name} privado.")
        return "\n".join(res)
    except Exception as e:
        return f"\n[GCP] Erro (Verifique GOOGLE_APPLICATION_CREDENTIALS): {str(e)}"