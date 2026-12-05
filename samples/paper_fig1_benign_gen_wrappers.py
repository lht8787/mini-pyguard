import base64
import os
import urllib.parse
import urllib.request
# Mẫu Benign bị báo nhầm trong Figure 1 của bài báo

def get_local_preview_image(filename: str, subfolder: str):
    port = os.environ.get("PORT_CMFY", "8889")
    server_address = f"localhost:{port}"

    data = {"filename": filename, "subfolder": subfolder}
    url_values = urllib.parse.urlencode(data)
    req_url = f"http://{server_address}/view?{url_values}"

    response = urllib.request.urlopen(req_url)
    image_bytes = response.read()
    return base64.b64encode(image_bytes).decode("utf-8")