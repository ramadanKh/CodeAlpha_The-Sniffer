import scapy.all as net_tools

# Display the banner at the start of the program
print("""
               ________            _____       _ ________
              /_  __/ /_  ___     / ___/____  (_) __/ __/__  _____
               / / / __ \/ _ \    \__ \/ __ \/ / /_/ /_/ _ \/ ___/
              / / / / / /  __/   ___/ / / / / / __/ __/  __/ /
             /_/ /_/ /_/\___/   /____/_/ /_/_/_/ /_/  \___/_/

                    By: Ramadan Khalil
""")

print("The Sniffer is waiting...\n")


def capture_traffic():
    # Capture 5 packets (change count or remove it for continuous capture)
    net_tools.sniff(
        store=False,
        prn=analyze_packet,
        count=5
    )


def analyze_packet(pkt):

    print("=" * 70)

    # Check if the packet contains an IP layer
    if pkt.haslayer(net_tools.IP):

        ip_source = pkt[net_tools.IP].src
        ip_destination = pkt[net_tools.IP].dst
        protocol_num = pkt[net_tools.IP].proto

        display_message(f"Source IP      : {ip_source}")
        display_message(f"Destination IP : {ip_destination}")

        # Identify protocol
        if pkt.haslayer(net_tools.TCP):
            protocol = "TCP"
            display_message(f"Protocol       : {protocol}")

            display_message(f"Source Port    : {pkt[net_tools.TCP].sport}")
            display_message(f"Destination Port: {pkt[net_tools.TCP].dport}")

        elif pkt.haslayer(net_tools.UDP):
            protocol = "UDP"
            display_message(f"Protocol       : {protocol}")

            display_message(f"Source Port    : {pkt[net_tools.UDP].sport}")
            display_message(f"Destination Port: {pkt[net_tools.UDP].dport}")

        elif pkt.haslayer(net_tools.ICMP):
            protocol = "ICMP"
            display_message(f"Protocol       : {protocol}")

        else:
            display_message(f"Protocol Number: {protocol_num}")

        # Display payload if present
        if pkt.haslayer(net_tools.Raw):
            payload = pkt[net_tools.Raw].load

            display_message("\nPayload:")

            try:
                display_message(payload.decode(errors="ignore"))
            except:
                display_message(str(payload))

    print("=" * 70)
    print()


def display_message(msg):
    print(msg)


# Start packet capture
capture_traffic()