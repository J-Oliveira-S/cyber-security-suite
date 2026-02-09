import requests

def send_alert(message, level="INFO"):
    # Crie um Webhook gratuito no Discord ou Slack do cliente
    webhook_url = "https://discord.com/api/webhooks/SEU_WEBHOOK_AQUI"
    
    color = 16711680 if level == "CRITICAL" else 65280 # Vermelho ou Verde
    
    data = {
        "username": "Cyber Sentinel Bot",
        "embeds": [{
            "title": f"Alerta de Segurança: {level}",
            "description": message,
            "color": color
        }]
    }
    try:
        requests.post(webhook_url, json=data)
    except:
        pass