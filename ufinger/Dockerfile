FROM python:3.12-alpine

WORKDIR /app

# arp-scan does the ARP discovery; the IEEE OUI list is bundled as a
# Python-side vendor fallback (arp-scan ships its own vendor DB too).
RUN apk add --no-cache arp-scan \
 && (wget -qO /app/oui.txt https://standards-oui.ieee.org/oui/oui.txt \
     || wget -qO /app/oui.txt https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes \
     || true)

COPY ufinger.py /app/ufinger.py

ENV UFINGER_PORT=8085 \
    UFINGER_SUBNET=192.168.0.0/24 \
    UFINGER_SCAN_INTERVAL=900 \
    UFINGER_DATA_DIR=/data

VOLUME ["/data"]

CMD ["python3", "/app/ufinger.py"]
