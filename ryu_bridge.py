import anvil.server
import requests
import time

# 1. ضع مفتاح الـ Uplink الذي نسخته من Anvil داخل علامات التنصيص هنا
UPLINK_KEY = "server_BXXCYXJ2O5FPP7EKN4XLSQMM-3TE2MNFFA55F342Q"
anvil.server.connect(UPLINK_KEY)

# 2. هذه الدالة ستناديها واجهة Anvil لجلب عدد السويتشات النشطة
@anvil.server.callable
def get_active_switches():
    try:
        # Ryu يفتح منفذ 8080 للـ REST API
        ryu_url = "http://127.0.0.1:8080/stats/switches"
        response = requests.get(ryu_url)
        
        if response.status_code == 200:
            switches = response.json()
            return {"status": "success", "count": len(switches), "switches": switches}
        else:
            return {"status": "error", "message": "Ryu API returned an error"}
            
    except requests.exceptions.ConnectionError:
        return {"status": "error", "message": "Cannot connect to RYU. Is it running?"}

# إبقاء السكريبت يعمل للانتظار لاستقبال أوامر من Anvil
print("⚡ Anvil Uplink is RUNNING! Connected to the Cloud Dashboard.")
print("Waiting for requests from Anvil...")
anvil.server.wait_forever()

