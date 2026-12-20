FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap sqlmap nikto ffuf ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN (apt-get update \
 && apt-get install -y --no-install-recommends nuclei dalfox \
 ; rm -rf /var/lib/apt/lists/*) || true

WORKDIR /work
