#!/usr/bin/env bash
# ==============================================================================
# CyberLab — Suíte automatizada de testes de regressão de regras (wazuh-logtest)
# ==============================================================================
# Valida automaticamente no SIEM01:
#   - Integridade global de todos os 8 XMLs via `wazuh-analysisd -t`
#   - Casos POSITIVOS (regras de análise heurística: T1046, T1110, T1048.003)
#   - Casos NEGATIVOS / ANTI-REGRESSÃO (supressão cirúrgica de FPs da Fase 4:
#     100509 TCP-only, 100580 Spotify P2P, 100581 SSH admin vs 100519 atacante)
#
# Nota técnica:
#   Regras baseadas em `windows_eventchannel` (100531, 100540-100541, 100550-100553,
#   100560-100564, 100572-100574, 100582-100586) e `rootcheck` (100587) têm sua
#   sintaxe/PCRE2 validada por `wazuh-analysisd -t` aqui e validação funcional ao
#   vivo pelo `smoke-test-kali.sh` / replay de eventos reais.
#
# Uso:
#   sudo bash scripts/test-rules.sh
# ==============================================================================

set -uo pipefail

if [[ -t 1 ]]; then
  GREEN='\033[0;32m'
  RED='\033[0;31m'
  CYAN='\033[0;36m'
  BOLD='\033[1m'
  RESET='\033[0m'
else
  GREEN='' RED='' CYAN='' BOLD='' RESET=''
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo -e "${RED}[ERRO] Execute como root (ex.: sudo bash $0).${RESET}"
  exit 1
fi

LOGTEST="/var/ossec/bin/wazuh-logtest"
PASS_COUNT=0
FAIL_COUNT=0

# Função auxiliar: executa logtest com entrada isolada e valida presença/ausência de rule IDs
# Parâmetros:
#   $1 = Nome do teste
#   $2 = Rule ID esperado (obrigatório aparecer)
#   $3 = Rule ID proibido (opcional; não pode aparecer, deixe "" se não houver)
#   stdin = Linhas de log para enviar ao wazuh-logtest
run_case() {
  local name="$1"
  local expect_id="$2"
  local forbid_id="$3"
  local input_data
  input_data="$(cat)"

  local output
  output="$(printf '%s\n' "${input_data}" | "${LOGTEST}" 2>&1)"

  local ok_expect=true
  local ok_forbid=true

  if [[ -n "${expect_id}" ]] && ! echo "${output}" | grep -qE "id: '${expect_id}'"; then
    ok_expect=false
  fi

  if [[ -n "${forbid_id}" ]] && echo "${output}" | grep -qE "id: '${forbid_id}'"; then
    ok_forbid=false
  fi

  if [[ "${ok_expect}" == true && "${ok_forbid}" == true ]]; then
    echo -e "  ${GREEN}[PASS]${RESET} ${name}"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    echo -e "  ${RED}[FAIL]${RESET} ${name}"
    [[ "${ok_expect}" == false ]] && echo "         Esperava rule id '${expect_id}', mas não disparou."
    [[ "${ok_forbid}" == false ]] && echo "         Rule id proibido '${forbid_id}' disparou indevidamente!"
    echo "         IDs observados: $(echo "${output}" | grep -oE "id: '[0-9]+'" | tr '\n' ' ')"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

echo -e "${BOLD}======================================================================${RESET}"
echo -e "${BOLD}  CyberLab — Suíte de Testes de Regressão (Wazuh Rules)${RESET}"
echo -e "${BOLD}======================================================================${RESET}"

# 0. Teste global de sintaxe XML/PCRE2
echo -e "\n${CYAN}==> [0] Validação global de sintaxe (wazuh-analysisd -t)${RESET}"
if /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1; then
  echo -e "  ${GREEN}[PASS]${RESET} Sintaxe global de todos os arquivos XML e expressões PCRE2 válida"
  PASS_COUNT=$((PASS_COUNT + 1))
else
  echo -e "  ${RED}[FAIL]${RESET} wazuh-analysisd -t retornou erro! Abortando bateria."
  exit 1
fi

# 1. T1046 — Windows Firewall (positivo TCP vs negativo UDP Fase 4)
echo -e "\n${CYAN}==> [1] Cenário 01 (T1046) — Windows Firewall (100509 / 100510)${RESET}"

run_case "POS: 3x DROP TCP em portas distintas (KALI01 -> DC01) dispara 100510" "100510" "" <<'EOF'
2026-12-14 10:49:24 DROP TCP 10.10.10.66 10.10.10.10 52098 49667 44 S 1728779692 0 1024 - - - RECEIVE 1552
2026-12-14 10:49:29 DROP TCP 10.10.10.66 10.10.10.10 52098 47001 44 S 1728779692 0 1024 - - - RECEIVE 4
2026-12-14 10:50:08 DROP TCP 10.10.10.66 10.10.10.10 52098 49666 44 S 1728779692 0 1024 - - - RECEIVE 1192
EOF

run_case "NEG (Fase 4): 4x DROP UDP em portas distintas (DC01) fica em 4101 e NÃO dispara 100510" "4101" "100510" <<'EOF'
2026-12-14 10:49:24 DROP UDP 10.10.10.10 10.10.10.100 53 51001 76 - - - - - - - RECEIVE 100
2026-12-14 10:49:25 DROP UDP 10.10.10.10 10.10.10.100 137 51002 76 - - - - - - - RECEIVE 100
2026-12-14 10:49:26 DROP UDP 10.10.10.10 10.10.10.100 138 51003 76 - - - - - - - RECEIVE 100
2026-12-14 10:49:27 DROP UDP 10.10.10.10 10.10.10.100 389 51004 76 - - - - - - - RECEIVE 100
EOF

# 2. T1046 — Suricata ET SCAN (100519 + 100520)
echo -e "\n${CYAN}==> [2] Cenário 01 (T1046) — Suricata IDS (100519 / 100520)${RESET}"

run_case "POS: 3x alertas ET SCAN em portas distintas (KALI01 -> WEB01) dispara 100520" "100520" "" <<'EOF'
{"timestamp":"2026-12-14T14:55:52.059815-0300","event_type":"alert","src_ip":"10.10.10.66","dest_ip":"10.10.10.20","dest_port":3306,"proto":"TCP","alert":{"signature_id":2010937,"signature":"ET SCAN Suspicious inbound to mySQL port 3306","category":"Potentially Bad Traffic","severity":2}}
{"timestamp":"2026-12-14T14:55:52.986364-0300","event_type":"alert","src_ip":"10.10.10.66","dest_ip":"10.10.10.20","dest_port":5801,"proto":"TCP","alert":{"signature_id":2002910,"signature":"ET SCAN Potential VNC Scan 5800-5820","category":"Attempted Information Leak","severity":2}}
{"timestamp":"2026-12-14T14:55:53.608550-0300","event_type":"alert","src_ip":"10.10.10.66","dest_ip":"10.10.10.20","dest_port":1433,"proto":"TCP","alert":{"signature_id":2010935,"signature":"ET SCAN Suspicious inbound to MSSQL port 1433","category":"Potentially Bad Traffic","severity":2}}
EOF

# 3. T1110 — Força bruta Suricata + OpenSSH 9.8+
echo -e "\n${CYAN}==> [3] Cenário 02 (T1110) — Suricata BruteForce e OpenSSH 9.8+ (100521 / 100530)${RESET}"

run_case "POS: Suricata sid:2006546 (LibSSH BruteForce) dispara 100521" "100521" "" <<'EOF'
{"timestamp":"2026-12-14T14:17:27.284911-0300","event_type":"alert","src_ip":"10.10.10.66","src_port":56554,"dest_ip":"10.10.10.20","dest_port":22,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2006546,"rev":9,"signature":"ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack","category":"Attempted Administrator Privilege Gain","severity":1}}
EOF

run_case "POS: OpenSSH 9.8+ PerSourcePenalties (srclimit_penalise) dispara 100530" "100530" "" <<'EOF'
Dec 14 14:17:33 web01 sshd[1841]: srclimit_penalise: 10.10.10.66/32: activating ipv4 penalty of 16 seconds for penalty: failed authentication
EOF

# 4. T1048.003 — Exfiltração HTTP Suricata (100570 / 100571)
echo -e "\n${CYAN}==> [4] Cenário 06 (T1048.003) — Exfiltração HTTP Suricata (100570 / 100571)${RESET}"

run_case "POS: Suricata HTTP POST p/ IP direto via PowerShell dispara 100570" "100570" "" <<'EOF'
{"timestamp":"2026-12-14T11:20:01.100000-0300","event_type":"http","src_ip":"10.10.10.100","src_port":54321,"dest_ip":"10.10.10.66","dest_port":8080,"proto":"TCP","http":{"hostname":"10.10.10.66","url":"/upload","http_user_agent":"Mozilla/5.0 (Windows NT; Windows NT 10.0; pt-BR) WindowsPowerShell/5.1.22621.1","http_method":"POST","protocol":"HTTP/1.1","status":200,"length":35098}}
EOF

run_case "POS: Suricata ET HUNTING Dotted Quad Host ZIP dispara 100571" "100571" "" <<'EOF'
{"timestamp":"2026-12-14T11:20:01.150000-0300","event_type":"alert","src_ip":"10.10.10.100","src_port":54321,"dest_ip":"10.10.10.66","dest_port":8080,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2034567,"rev":1,"signature":"ET HUNTING Dotted Quad Host ZIP Request","category":"Misc activity","severity":3}}
EOF

# 5. Fase 4 — Tuning de falsos positivos (anti-regressão cirúrgica)
echo -e "\n${CYAN}==> [5] Fase 4 (Tuning FP) — Supressão cirúrgica e anti-regressão (100580 / 100581)${RESET}"

run_case "NEG (Fase 4): Spotify P2P broadcast (10.10.10.1 -> .255:57621) é suprimido por 100580" "100580" "" <<'EOF'
{"timestamp":"2026-12-14T12:00:00.000000-0300","event_type":"alert","src_ip":"10.10.10.1","src_port":57621,"dest_ip":"10.10.10.255","dest_port":57621,"proto":"UDP","alert":{"action":"allowed","gid":1,"signature_id":2027397,"rev":2,"signature":"ET INFO Spotify P2P Client","category":"Not Suspicious Traffic","severity":3}}
EOF

run_case "NEG (Fase 4): SSH admin (10.10.10.1 -> :22, sid:2001219) é suprimido por 100581" "100581" "" <<'EOF'
{"timestamp":"2026-12-14T12:05:00.000000-0300","event_type":"alert","src_ip":"10.10.10.1","src_port":55123,"dest_ip":"10.10.10.20","dest_port":22,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2001219,"rev":21,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}
EOF

run_case "POS (Anti-regressão): SSH Scan do KALI01 (10.10.10.66 -> :22) NÃO cai na 100581 e dispara 100519" "100519" "100581" <<'EOF'
{"timestamp":"2026-12-14T12:05:05.000000-0300","event_type":"alert","src_ip":"10.10.10.66","src_port":49120,"dest_ip":"10.10.10.20","dest_port":22,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2001219,"rev":21,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}
EOF

# Resumo final
echo -e "\n${BOLD}----------------------------------------------------------------------${RESET}"
echo -e "  Placar: ${GREEN}${PASS_COUNT} PASS${RESET} | ${RED}${FAIL_COUNT} FAIL${RESET}"
echo -e "${BOLD}----------------------------------------------------------------------${RESET}"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
exit 0
