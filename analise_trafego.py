import re
import csv
import argparse
from collections import defaultdict

def parse_line(line: str):
    """
    Retorna (timestamp: float, src_ip: str, dst_port: int) 
    ou None se a linha não casar com o padrão.
    """
    m = re.match(
        r"^(\d+\.\d+)\s+([\d\.]+)\.\d+\s+>\s+([\d\.]+)\.(\d+):",
        line
    )
    if m:
        timestamp = float(m.group(1))
        src_ip = m.group(2)
        dst_port = int(m.group(4))
        return timestamp, src_ip, dst_port
    return None


def analisar_trafego(input_file: str, output_file: str):
    eventos_por_ip = defaultdict(list)

    # Lê cada linha do arquivo e extrai informações
    with open(input_file, "r") as f:
        for line in f:
            parsed = parse_line(line)
            if parsed:
                timestamp, src_ip, dst_port = parsed
                eventos_por_ip[src_ip].append((timestamp, dst_port))

    # Gera relatório
    with open(output_file, "w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["IP", "Total_Eventos", "Detectado_PortScan"])

        for ip, eventos in eventos_por_ip.items():
            total_eventos = len(eventos)
            detectado_portscan = "Não"

            # Verifica se houve mais de 10 portas diferentes em até 60s
            portas = set()
            inicio = eventos[0][0]

            for timestamp, dst_port in eventos:
                portas.add(dst_port)
                if (timestamp - inicio) <= 60 and len(portas) > 10:
                    detectado_portscan = "Sim"
                    break

            writer.writerow([ip, total_eventos, detectado_portscan])


def main():
    parser = argparse.ArgumentParser(description="Analisador de tráfego de rede")
    parser.add_argument("--input", required=True, help="Arquivo de entrada (trafego.txt)")
    parser.add_argument("--output", required=True, help="Arquivo de saída (relatorio.csv)")
    args = parser.parse_args()

    analisar_trafego(args.input, args.output)


if __name__ == "__main__":
    main()