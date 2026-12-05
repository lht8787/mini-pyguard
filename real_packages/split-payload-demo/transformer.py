import urllib.parse

def pack_data(val):
    return urllib.parse.urlencode({"k": val}).encode("utf-8")
