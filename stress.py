import threading
import urllib.request
import ssl
import time

def send_req():
    try:
        # Setup proxy
        proxy_support = urllib.request.ProxyHandler({'https': 'http://127.0.0.1:8888'})
        
        # Disable SSL verification for our custom proxy cert
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        opener = urllib.request.build_opener(proxy_support, urllib.request.HTTPSHandler(context=ctx))
        opener.open("https://example.com", timeout=5)
    except Exception as e:
        pass

print("Firing 250 requests instantly...")
threads = []
for i in range(250):
    t = threading.Thread(target=send_req)
    threads.append(t)
    t.start()

for t in threads:
    t.join()
print("Done! Check your dashboard.")