from __future__ import annotations
import re
import csv
import argparse
from collections import defaultdict, deque
from typing import Dict, Deque, Tuple, Set


# Regex para capturar timestamp e pares IP:porta (IPv4)
# Exemplo de linha esperada:
# 0.000000 IP 10.0.0.5.12345 > 192.168.1.2.80: S ...
LINE_RE = re.compile(r"^(?P<ts>\d+\.\d+)\s+IP\s+(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\.(?P<src_port>\d+)\s+>\s+(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})\.(?P<dst_port>\d+)")




def parse_line(line: str):
"""retorna (timestamp: float, src_ip: str, dst_port: int) ou None se nao casar"""
m = LINE_RE.search(line)
if not m:
return None
ts = float(m.group('ts'))
src_ip = m.group('src_ip')
dst_port = int(m.group('dst_port'))
return ts, src_ip, dst_port




def analyze(input_path: str, output_path: str) -> None:
"""analisa o arquivo de trafego e escreve o CSV de relatorio."""
# contadores simples
total_events: Dict[str, int] = defaultdict(int)
# para cada IP: deque de (timestamp, dst_port) ordenados por leitura
history: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
detected_scan: Dict[str, bool] = defaultdict(bool)


with open(input_path, 'r', encoding='utf-8', errors='ignore') as f:
for line_no, line in enumerate(f, start=1):
parsed = parse_line(line)
if parsed is None:
# pula linhas que não batem com o padrao
continue
ts, src_ip, dst_port = parsed


total_events[src_ip] += 1


if detected_scan[src_ip]:
# ja detectado; ainda contabilizamos eventos, mas nao precisamos re-check
history[src_ip].append((ts, dst_port))
continue


dq = history[src_ip]
dq.append((ts, dst_port))


# remove entradas antigas (maior que 60s da janela atual)
cutoff = ts - 60.0
while dq and dq[0][0] < cutoff:
dq.popleft()


# conta portas distintas na janela atual
distinct_ports: Set[int] = set(port for (_t, port) in dq)
if len(distinct_ports) > 10:
detected_scan[src_ip] = True


# escreve CSV
with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
writer = csv.writer(csvfile)
writer.writerow(['IP', 'Total_Eventos', 'Detectado_PortScan'])
for ip in sorted(total_events.keys(), key=lambda s: tuple(map(int, s.split('.')))):
writer.writerow([ip, total_events[ip], 'Sim' if detected_scan[ip] else 'Não'])




def main():
parser = argparse.ArgumentParser(description='Analisa trafego TCP/IP e detecta port scan.')
parser.add_argument('--input', '-i', default='trafego.txt', help='arquivo de entrada (tcpdump)')
parser.add_argument('--output', '-o', default='relatorio.csv', help='arquivo CSV de saída')
args = parser.parse_args()


analyze(args.input, args.output)
print(f"Análise finalizada. Relatório gravado em: {args.output}")




if __name__ == '__main__':
main()