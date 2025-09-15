# Μετατροπή αριθμητικών IDs πρωτοκόλλων στα αντίστοιχα αναγνωρίσιμα ονόματα
def convert_protocol(protocol_num):
    protocol_mapping = {6: "TCP", 17: "UDP", 1: "ICMP"}
    return protocol_mapping.get(protocol_num, f"Unknown ({protocol_num})")
