def advisor_menu():
    print("\n--- CYBER ADVISOR & SCRIPT GENERATOR ---")
    print("O que você deseja fazer?")
    print("1. [AD] Criar usuário no Active Directory (PowerShell)")
    print("2. [AD] Listar usuários com senha expirada (PowerShell)")
    print("3. [Rede] Varredura silenciosa de IP (Kali/Bash)")
    print("4. [Rede] Capturar tráfego de DNS (Kali/Tcpdump)")
    print("5. [Consultoria] Qual ferramenta usar para...?")
    
    choice = input("Escolha (1-5): ")
    
    if choice == '1':
        u = input("Nome do Usuário: ")
        p = input("Senha Inicial: ")
        print(f"\n[GERADOR POWERSHELL] Copie e rode no DC:")
        print("-" * 40)
        print(f'New-ADUser -Name "{u}" -GivenName "{u}" -SamAccountName "{u}" -UserPrincipalName "{u}@dominio.local" -AccountPassword (ConvertTo-SecureString "{p}" -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $false')
        print("-" * 40)
        
    elif choice == '2':
        print(f"\n[GERADOR POWERSHELL] Auditoria de Senhas:")
        print("-" * 40)
        print('Get-ADUser -Filter {Enabled -eq $True} -Properties PasswordLastSet, PasswordNeverExpires | Select-Object Name, @{N="PasswordAge";E={((Get-Date) - $_.PasswordLastSet).Days}} | Where-Object {$_.PasswordAge -gt 90}')
        print("-" * 40)
        
    elif choice == '3':
        target = input("IP Alvo: ")
        print(f"\n[GERADOR BASH/KALI] Salve como scan.sh:")
        print("-" * 40)
        print(f'#!/bin/bash\necho "Escaneando {target}..."\nnmap -Pn -sS -T4 -p- {target} -oN relatorio.txt\necho "Feito."')
        print("-" * 40)

    elif choice == '4':
        print(f"\n[GERADOR KALI] Sniffer de DNS:")
        print("-" * 40)
        print("sudo tcpdump -i eth0 -n udp port 53")
        print("-" * 40)

    elif choice == '5':
        query = input("Descreva o problema (ex: quebrar senha, wifi, site lento): ").lower()
        print("\n--- RECOMENDAÇÃO DA IA ---")
        if "senha" in query or "hash" in query:
            print("FERRAMENTA: John the Ripper ou Hashcat.")
            print("USO: Ideal para testar força de senhas offline.")
        elif "wifi" in query or "wireless" in query:
            print("FERRAMENTA: Aircrack-ng Suite.")
            print("USO: Monitoramento e injeção de pacotes em redes WPA/WPA2.")
        elif "site" in query or "web" in query:
            print("FERRAMENTA: Burp Suite (Community).")
            print("USO: Interceptar requisições HTTP e achar falhas lógicas.")
        elif "ad" in query or "active directory" in query:
            print("FERRAMENTA: BloodHound.")
            print("USO: Mapear relações de confiança e caminhos de ataque no AD.")
        else:
            print("Sugestão Genérica: Use o Google Dorks ou consulte o MITRE ATT&CK.")
            
    return "Consulta finalizada."