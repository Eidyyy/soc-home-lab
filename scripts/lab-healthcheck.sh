#!/usr/bin/env bash
# ==============================================================================
# CyberLab — Health-Check do ambiente SOC (SIEM01)
# ==============================================================================
# Verifica rapidamente a saúde do SIEM01 antes de rodar cenários ou manutenções:
#   - Relógio e fuso horário (essencial para correlação de logs)
#   - Serviços Wazuh (manager, indexer, dashboard)
#   - Uso de disco (/) e memória RAM
#   - Validação de sintaxe das regras customizadas (wazuh-analysisd -t)
#   - Status dos agentes conectados (agent_control -l)
#   - Erros recentes no ossec.log e eventuais alertas de fila cheia (202/203)
#
# Uso:
#   sudo bash scripts/lab-healthcheck.sh
# ==============================================================================

set -uo pipefail

# Cores ANSI (desativa se não for terminal interativo)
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

OK_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

ok()   { echo -e "  ${GREEN}[OK]${RESET}   $*"; OK_COUNT=$((OK_COUNT + 1)); }
warn() { echo -e "  ${YELLOW}[WARN]${RESET} $*"; WARN_COUNT=$((WARN_COUNT + 1)); }
fail() { echo -e "  ${RED}[FAIL]${RESET} $*"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
sec()  { echo -e "\n${CYAN}${BOLD}==> $*${RESET}"; }

if [[ "${EUID}" -ne 0 ]]; then
  echo -e "${RED}[ERRO] Execute como root (ex.: sudo bash $0).${RESET}"
  exit 1
fi

echo -e "${BOLD}======================================================================${RESET}"
echo -e "${BOLD}  CyberLab — Health-Check do SIEM01 ($(hostname) / $(date '+%Y-%m-%d %H:%M:%S %Z'))${RESET}"
echo -e "${BOLD}======================================================================${RESET}"

# 1. Relógio e fuso horário
sec "1. Relógio e fuso horário"
TZ_CURRENT=$(timedatectl show -p Timezone --value 2>/dev/null || echo "desconhecido")
if [[ "${TZ_CURRENT}" == "America/Sao_Paulo" ]]; then
  ok "Fuso horário correto: ${TZ_CURRENT} ($(date '+%H:%M:%S %z'))"
else
  warn "Fuso horário atual é '${TZ_CURRENT}' (esperado: America/Sao_Paulo)"
fi

# 2. Serviços do Wazuh e Grafana
sec "2. Serviços Wazuh e Observabilidade"
for svc in wazuh-manager wazuh-indexer wazuh-dashboard; do
  if systemctl is-active --quiet "${svc}"; then
    ok "${svc}: active"
  else
    fail "${svc}: NÃO está ativo (status: $(systemctl is-active "${svc}" 2>/dev/null || echo 'unknown'))"
  fi
done
if systemctl list-unit-files grafana-server.service >/dev/null 2>&1; then
  if systemctl is-active --quiet grafana-server; then
    ok "grafana-server: active (porta 3000)"
  else
    warn "grafana-server: instalado, mas não está ativo"
  fi
fi

# 3. Recursos do sistema (Disco e RAM)
sec "3. Recursos do sistema (Disco e Memória)"
DISK_PCT=$(df -P / | awk 'NR==2 {gsub("%",""); print $5}')
DISK_AVAIL=$(df -h / | awk 'NR==2 {print $4}')
if [[ "${DISK_PCT}" -lt 80 ]]; then
  ok "Disco (/): ${DISK_PCT}% usado (${DISK_AVAIL} livres)"
elif [[ "${DISK_PCT}" -lt 90 ]]; then
  warn "Disco (/): ${DISK_PCT}% usado (${DISK_AVAIL} livres) — considere limpar logs/índices antigos"
else
  fail "Disco (/): ${DISK_PCT}% usado (${DISK_AVAIL} livres) — risco de parada do Indexer!"
fi

MEM_INFO=$(free -h | awk '/^Mem:/ {printf "Total: %s | Usada: %s | Disponível: %s", $2, $3, $7}')
ok "Memória RAM: ${MEM_INFO}"

# 4. Regras customizadas do CyberLab e validação de sintaxe
sec "4. Regras customizadas do CyberLab"
EXPECTED_RULES=(
  "windows-firewall_rules.xml"
  "suricata_custom_rules.xml"
  "t1110_brute_force_rules.xml"
  "t1558_kerberoasting_rules.xml"
  "t1550_pth_lateral_rules.xml"
  "t1053_scheduled_task_rules.xml"
  "t1048_exfiltration_rules.xml"
  "tuning_fp_rules.xml"
)

MISSING_RULES=0
for rule_file in "${EXPECTED_RULES[@]}"; do
  if [[ -f "/var/ossec/etc/rules/${rule_file}" ]]; then
    ok "Presente: /var/ossec/etc/rules/${rule_file}"
  else
    fail "Ausente:  /var/ossec/etc/rules/${rule_file}"
    MISSING_RULES=$((MISSING_RULES + 1))
  fi
done

if /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1; then
  ok "Validação de sintaxe (wazuh-analysisd -t): sem erros"
else
  fail "Validação de sintaxe (wazuh-analysisd -t): FALHOU! Rode manualmente para ver o erro."
fi

# 5. Status dos agentes Wazuh
sec "5. Agentes Wazuh conectados"
AGENT_LIST=$(/var/ossec/bin/agent_control -l 2>/dev/null || true)
if [[ -z "${AGENT_LIST}" ]]; then
  fail "Não foi possível consultar /var/ossec/bin/agent_control -l"
else
  ACTIVE_AGENTS=$(echo "${AGENT_LIST}" | grep -c ", Active" || true)
  DISCONN_AGENTS=$(echo "${AGENT_LIST}" | grep -c ", Disconnected" || true)
  NEVER_AGENTS=$(echo "${AGENT_LIST}" | grep -c ", Never connected" || true)

  echo "${AGENT_LIST}" | grep -E "^\s+ID:" | while IFS= read -r line; do
    echo "         ${line}"
  done

  if [[ "${DISCONN_AGENTS}" -eq 0 && "${NEVER_AGENTS}" -eq 0 && "${ACTIVE_AGENTS}" -gt 0 ]]; then
    ok "Agentes: ${ACTIVE_AGENTS} Active, 0 Disconnected"
  elif [[ "${ACTIVE_AGENTS}" -gt 0 ]]; then
    warn "Agentes: ${ACTIVE_AGENTS} Active, ${DISCONN_AGENTS} Disconnected, ${NEVER_AGENTS} Never connected (normal se alguma VM estiver desligada)"
  else
    warn "Nenhum agente ativo no momento (${DISCONN_AGENTS} Disconnected)"
  fi
fi

# 6. Saúde da ingestão (erros no ossec.log e fila de eventos 202/203)
sec "6. Saúde de ingestão e logs do manager"
RECENT_ERRORS=$(tail -n 100 /var/ossec/logs/ossec.log 2>/dev/null | grep -ac "ERROR:" || true)
if [[ "${RECENT_ERRORS}" -eq 0 ]]; then
  ok "ossec.log (últimas 100 linhas): 0 linhas ERROR"
else
  warn "ossec.log (últimas 100 linhas): ${RECENT_ERRORS} linha(s) ERROR — confira com: sudo grep -a 'ERROR:' /var/ossec/logs/ossec.log | tail -n 10"
fi

ALERTS_TODAY="/var/ossec/logs/alerts/alerts.json"
if [[ -f "${ALERTS_TODAY}" ]]; then
  QUEUE_ALERTS=$(grep -cE '"id":"(202|203)"' "${ALERTS_TODAY}" 2>/dev/null || true)
  TOTAL_TODAY=$(wc -l < "${ALERTS_TODAY}" 2>/dev/null || echo 0)
  if [[ "${QUEUE_ALERTS}" -eq 0 ]]; then
    ok "alerts.json hoje: ${TOTAL_TODAY} alertas, 0 alertas de fila cheia (202/203)"
  else
    warn "alerts.json hoje: ${QUEUE_ALERTS} alerta(s) de fila cheia (202/203) em ${TOTAL_TODAY} alertas"
  fi
else
  warn "Arquivo ${ALERTS_TODAY} ainda não existe hoje"
fi

# Resumo final
echo -e "\n${BOLD}----------------------------------------------------------------------${RESET}"
echo -e "  Resumo: ${GREEN}${OK_COUNT} OK${RESET} | ${YELLOW}${WARN_COUNT} WARN${RESET} | ${RED}${FAIL_COUNT} FAIL${RESET}"
echo -e "${BOLD}----------------------------------------------------------------------${RESET}"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
exit 0
