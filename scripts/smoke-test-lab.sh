#!/usr/bin/env bash
# ==============================================================================
# CyberLab — Smoke Test de Validação Ponta a Ponta da Telemetria (KALI01)
# ==============================================================================
# Uso exclusivo no laboratório isolado VMnet2 (10.10.10.0/24).
# Valida rapidamente se o sensor de rede (Suricata na WEB01), o agente Wazuh e
# as regras heurísticas no SIEM01 estão operacionais ponta a ponta:
#   1. Conectividade na rede isolada (WEB01 e DC01)
#   2. Verificação T1046 (4 portas monitoradas -> regras 100519 e 100520)
#   3. Verificação T1048.003 (HTTP POST sintético p/ IP literal -> regra 100570)
#
# Travas de segurança:
#   - Aborta imediatamente se o host não possuir o IP 10.10.10.66 na rede isolada.
#   - Exige confirmação manual explícita ("SIM") antes de enviar qualquer tráfego.
#
# Uso no KALI01:
#   bash smoke-test-lab.sh
# ==============================================================================

set -uo pipefail

if [[ -t 1 ]]; then
  GREEN='\033[0;32m'
  YELLOW='\033[1;33m'
  RED='\033[0;31m'
  CYAN='\033[0;36m'
  BOLD='\033[1m'
  RESET='\033[0m'
else
  GREEN='' YELLOW='' RED='' CYAN='' BOLD='' RESET=''
fi

EXPECTED_SRC_IP="10.10.10.66"
TARGET_WEB="10.10.10.20"
TARGET_DC="10.10.10.10"

echo -e "${BOLD}======================================================================${RESET}"
echo -e "${BOLD}  CyberLab — Smoke Test de Telemetria SOC (Rede Isolada 10.10.10.0/24)${RESET}"
echo -e "${BOLD}======================================================================${RESET}"

# Trava 1: garantir que está rodando no KALI01 da VMnet2
if ! ip -4 addr show | grep -q "inet ${EXPECTED_SRC_IP}/"; then
  echo -e "${RED}[BLOQUEADO] Este script só pode ser executado no KALI01 (${EXPECTED_SRC_IP}) da rede isolada VMnet2.${RESET}"
  exit 1
fi
echo -e "  ${GREEN}[OK]${RESET} Trava de rede confirmada: origem ${EXPECTED_SRC_IP} (VMnet2)"

# Trava 2: confirmação manual
echo ""
echo "  Alvos do laboratório que serão testados:"
echo "    - WEB01 (${TARGET_WEB}): verificação de portas (T1046) + HTTP POST sintético (T1048.003)"
echo "    - DC01  (${TARGET_DC}): apenas checagem ICMP de conectividade"
echo ""
read -r -p "Confirmar execução no laboratório isolado? Digite SIM para continuar: " CONFIRM
if [[ "${CONFIRM}" != "SIM" ]]; then
  echo -e "${YELLOW}[CANCELADO] Execução cancelada pelo operador.${RESET}"
  exit 0
fi

START_TS="$(date -Is)"
echo -e "\n${CYAN}Início (ISO-8601): ${START_TS}${RESET}"

# Etapa 1: conectividade básica
echo -e "\n${CYAN}==> [1/3] Conferindo conectividade básica na VMnet2${RESET}"
for host_ip in "${TARGET_WEB}" "${TARGET_DC}"; do
  if ping -c 1 -W 2 "${host_ip}" >/dev/null 2>&1; then
    echo -e "  ${GREEN}[OK]${RESET} ${host_ip} respondeu ao ping"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} ${host_ip} não respondeu ao ping (verifique se a VM está ligada ou bloqueada)"
  fi
done

# Etapa 2: validação T1046 (Suricata ET SCAN -> 100519 + 100520)
echo -e "\n${CYAN}==> [2/3] Validando detecção de descoberta de serviços (T1046 -> 100519 / 100520)${RESET}"
echo "  Testando 4 portas TCP monitoradas na WEB01 (${TARGET_WEB}): 3306, 1433, 1521, 5432"
for port in 3306 1433 1521 5432; do
  nc -z -w 1 "${TARGET_WEB}" "${port}" >/dev/null 2>&1 || true
  echo "  -> TCP SYN enviado para ${TARGET_WEB}:${port}"
  sleep 1
done
echo -e "  ${GREEN}[OK]${RESET} Sequência T1046 enviada"

# Etapa 3: validação T1048.003 (Suricata HTTP POST p/ IP literal via curl -> 100570)
echo -e "\n${CYAN}==> [3/3] Validando detecção de HTTP POST para IP literal (T1048.003 -> 100570)${RESET}"
HTTP_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 3 \
  -X POST -d "cyberlab-smoke-test=ok&ts=${START_TS}" \
  "http://${TARGET_WEB}/smoke-test" 2>/dev/null || echo "000")
echo -e "  ${GREEN}[OK]${RESET} HTTP POST sintético enviado para http://${TARGET_WEB}/smoke-test (status HTTP: ${HTTP_CODE})"

END_TS="$(date -Is)"
echo -e "\n${BOLD}======================================================================${RESET}"
echo -e "  Smoke test concluído! Janela: ${START_TS} -> ${END_TS}"
echo -e "${BOLD}======================================================================${RESET}"
echo ""
echo "Próximo passo — rode no SIEM01 para confirmar os alertas gerados:"
echo "  grep -E '\"id\":\"(100519|100520|100570)\"' /var/ossec/logs/alerts/alerts.json | tail -n 15 | jq -r '[.timestamp, .agent.name, .rule.id, .rule.level, ((.rule.mitre.id // [\"-\"]) | join(\",\")), .rule.description] | @tsv'"
