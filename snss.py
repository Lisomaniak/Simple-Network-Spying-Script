from scapy.all import sniff, DNS,DNSQR, IP, TCP
from scapy.packet import Packet
from socket import gethostbyaddr
from time import sleep


def extract_dns(pkt: Packet) -> str:
    return pkt[DNSQR].qname.decode().removesuffix(".")

def handle_packet(pkt: Packet) -> None:
    if pkt.haslayer(DNS):
        host = 'dns ' + extract_dns(pkt)
    elif pkt.haslayer(TCP):
        payload = bytes(pkt[TCP].payload)
        if is_tls_hello_client(payload):
            host = 'sni ' + get_sni(payload) 
        else: return

    else: return
    print(host)

"""
# Record Layer	
Content Type	            1 byte
Version	                    2 bytes
Length	                    2 bytes

# Handshake Header	
Handshake Type	            1 byte
Length	                    3 bytes

# Client Hello Body	
legacy version	            2 bytes 
Random	                    32 bytes
Session ID Length	        1 byte      <- start +43
Session ID	                variable
Cipher Suites Length	    2 bytes
Cipher Suites	            variable
Compression Methods Length	1 byte
Compression Methods	        variable
Extensions Length	        2 bytes
Extensions	                variable
"""

def get_sni(payload:bytes) -> str:
    total_length = len(payload)

    ptr = 43 # start at session id length

    session_id_len = read_bytes(payload, ptr)
    ptr += 1 + session_id_len

    cipher_suit_len =read_bytes(payload, ptr, 2) 
    ptr += 2 + cipher_suit_len

    compression_methods_len = read_bytes(payload, ptr) 
    ptr += 1 + compression_methods_len

    if ptr >= total_length: return None

    ptr += 2
    while ptr < total_length:
        type = read_bytes(payload, ptr, 2)
        ptr += 2
        length = read_bytes(payload, ptr, 2)
        ptr += 2

        if type != 0x0000:
            ptr += length
        else:
            sni_data = payload[ptr : ptr+length]
            hostname = extract_sni_host(sni_data).decode()
            return hostname
    return None

"""
#Extension Wrapper	
Extension Type	            2 bytes 
Extension Length	        2 bytes
Server Name List Length	    2 bytes

#Server Name Entry	
Name Type	                1 byte 
Name Length	                2 bytes <- (0x07)
Name (hostname)	            variable
"""

def extract_sni_host(data:bytes) -> bytes:
    length = read_bytes(data, 7,2)
    return data[9:9+length]

def read_bytes(binary:bytes, index: int, length = 1) -> int:
    try:
        return int.from_bytes(binary[index:index+length], byteorder='big')
    except IndexError:
        print(f"Index {index} out of range")

def is_tls_hello_client(payload: bytes) -> bool:
    return len(payload) > 0 and payload[0] == 0x16 and len(payload) > 5 and payload[5] == 0x01 # is TLS and is Hello Client

def main():
    filters = 'tcp port 443 or udp port 53'

    sniff(filter= filters, store=0, prn=handle_packet)
        
if __name__ == "__main__":
    main()