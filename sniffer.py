from collections import defaultdict
from scapy.all import *

icmp_counter = defaultdict(int)

def packet_callback(packet):

    if packet.haslayer(IP):

        print("=" * 50)

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        protocol = "UNKNOWN"
        source_port = "N/A"
        dest_port = "N/A"


        if packet.haslayer(TCP):

            protocol = "TCP"

            print("[TCP PACKET DETECTED]")

            source_port = packet[TCP].sport
            dest_port = packet[TCP].dport

       
        elif packet.haslayer(UDP):

            protocol = "UDP"

            print("[UDP PACKET DETECTED]")

            source_port = packet[UDP].sport
            dest_port = packet[UDP].dport

       
        elif packet.haslayer(ICMP):

            protocol = "ICMP"

            print("[ICMP PACKET DETECTED]")

            print("ICMP has no ports")

           
            icmp_counter[src_ip] += 1

            print(f"ICMP Count from {src_ip}: {icmp_counter[src_ip]}")

           
            if icmp_counter[src_ip] > 10:

                print(f"Possible Ping Flood from {src_ip}")

        
        if packet.haslayer(Raw):

            try:

                payload = packet[Raw].load.decode(errors="ignore")

                print("[PAYLOAD DETECTED]")

                print(payload)

            except:
                pass

        
        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {protocol}")
        print(f"Source Port    : {source_port}")
        print(f"Dest Port      : {dest_port}")

        
        log = (
            f"Protocol: {protocol} | "
            f"Source IP: {src_ip} | "
            f"Destination IP: {dst_ip} | "
            f"Source Port: {source_port} | "
            f"Dest Port: {dest_port}\n"
        )

        with open("packets.log", "a") as file:

            file.write(log)

        print(log)

captured_packets=sniff(prn=packet_callback, count=20)

wrpcap("capture.pcap",captured_packets)


