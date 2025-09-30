# README - Análise de Tráfego de Rede

## Captura de Tráfego

1. Identifique sua interface de rede ativa:
   ```bash
   ip a
   ```
   ou
   ```bash
   ip route
   ```

2. Capture 60 segundos de tráfego IP com tcpdump:
   ```bash
   sudo timeout 60 tcpdump -i <interface> -nn -ttt ip > trafego.txt
   ```

## Execução do Script

Analise o arquivo capturado e gere o relatório CSV:
```bash
python3 analise_trafego.py --input trafego.txt --output relatorio.csv
```

## Saída (relatorio.csv)

O arquivo gerado terá três colunas:

- **IP**: endereço de origem identificado no tráfego.
- **Total_Eventos**: número total de eventos (linhas) desse IP.
- **Detectado_PortScan**: `Sim` se o IP acessou mais de 10 portas distintas em 60 segundos, caso contrário `Não`.

## Limitações

- Baixo tráfego pode gerar pouca informação, dificultando detecção de scans.
- Tráfego legítimo de alguns serviços (ex.: monitoramento, balanceadores) pode gerar falsos positivos.
- Scanners lentos (slow scan) podem não ser detectados.
- O parser ignora pacotes fora do formato IPv4 esperado.

---
Autor: Vitor Hugo
