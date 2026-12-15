#!/usr/bin/env bash
# ==============================================================================
# CyberLab — Deploy seguro de regras customizadas no Wazuh Manager (SIEM01)
# ==============================================================================
# Fluxo (Detection-as-Code):
#   1. Verifica se todos os 8 XMLs oficiais existem no diretório de origem.
#   2. Faz backup com timestamp das regras atuais de /var/ossec/etc/rules/.
#   3. Copia os XMLs novos com dono wazuh:wazuh e permissão 660.
#   4. Valida a sintaxe e PCRE2 com `wazuh-analysisd -t`.
#   5. Se falhar, executa ROLLBACK AUTOMÁTICO restaurando o backup e sai com erro.
#   6. Se passar, reinicia o `wazuh-manager` (a menos que --no-restart seja usado).
#
# Uso:
#   sudo bash scripts/deploy-rules.sh [caminho_para_detections/wazuh] [--no-restart]
#
# Exemplo no SIEM01 (se a pasta do repo estiver em ~/CyberLab):
#   sudo bash ~/CyberLab/scripts/deploy-rules.sh
# ==============================================================================

set -euo pipefail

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

if [[ "${EUID}" -ne 0 ]]; then
  echo -e "${RED}[ERRO] Execute como root (ex.: sudo bash $0).${RESET}"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SCRIPT_DIR}/../detections/wazuh"
NO_RESTART=false

for arg in "$@"; do
  case "${arg}" in
    --no-restart)
      NO_RESTART=true
      ;;
    *)
      SRC_DIR="${arg}"
      ;;
  esac
done

DEST_DIR="/var/ossec/etc/rules"
BACKUP_ROOT="/var/ossec/backup"
TIMESTAMP="$(date '+%Y%m%d-%H%M%S')"
BACKUP_DIR="${BACKUP_ROOT}/cyberlab-rules-${TIMESTAMP}"

RULE_FILES=(
  "windows-firewall_rules.xml"
  "suricata_custom_rules.xml"
  "t1110_brute_force_rules.xml"
  "t1558_kerberoasting_rules.xml"
  "t1550_pth_lateral_rules.xml"
  "t1053_scheduled_task_rules.xml"
  "t1048_exfiltration_rules.xml"
  "tuning_fp_rules.xml"
)

echo -e "${BOLD}======================================================================${RESET}"
echo -e "${BOLD}  CyberLab — Deploy seguro de regras Wazuh${RESET}"
echo -e "${BOLD}======================================================================${RESET}"
echo "  Origem:  ${SRC_DIR}"
echo "  Destino: ${DEST_DIR}"

# 1. Conferir origem
echo -e "\n${CYAN}[1/5] Conferindo arquivos de regras na origem...${RESET}"
if [[ ! -d "${SRC_DIR}" ]]; then
  echo -e "${RED}[FAIL] Diretório de origem não encontrado: ${SRC_DIR}${RESET}"
  exit 1
fi

for f in "${RULE_FILES[@]}"; do
  if [[ ! -f "${SRC_DIR}/${f}" ]]; then
    echo -e "${RED}[FAIL] Arquivo obrigatório ausente na origem: ${SRC_DIR}/${f}${RESET}"
    exit 1
  fi
done
echo -e "  ${GREEN}[OK]${RESET} Todos os ${#RULE_FILES[@]} arquivos XML encontrados na origem."

# 2. Backup das regras atuais
echo -e "\n${CYAN}[2/5] Criando backup das regras atuais em ${BACKUP_DIR}...${RESET}"
mkdir -p "${BACKUP_DIR}"
BACKED_UP=0
for f in "${RULE_FILES[@]}"; do
  if [[ -f "${DEST_DIR}/${f}" ]]; then
    cp -p "${DEST_DIR}/${f}" "${BACKUP_DIR}/${f}"
    BACKED_UP=$((BACKED_UP + 1))
  fi
done
echo -e "  ${GREEN}[OK]${RESET} Backup concluído (${BACKED_UP} arquivo(s) salvos)."

# 3. Copiar e ajustar permissões
echo -e "\n${CYAN}[3/5] Instalando regras e ajustando permissões (wazuh:wazuh / 660)...${RESET}"
for f in "${RULE_FILES[@]}"; do
  cp "${SRC_DIR}/${f}" "${DEST_DIR}/${f}"
  chown wazuh:wazuh "${DEST_DIR}/${f}"
  chmod 660 "${DEST_DIR}/${f}"
  echo "  -> ${f}"
done

# 4. Validar sintaxe com wazuh-analysisd -t (com rollback automático em caso de falha)
echo -e "\n${CYAN}[4/5] Validando sintaxe das regras com wazuh-analysisd -t...${RESET}"
if ! TEST_OUT=$(/var/ossec/bin/wazuh-analysisd -t 2>&1); then
  echo -e "${RED}[FAIL] Validação falhou! Saída do wazuh-analysisd:${RESET}"
  echo "${TEST_OUT}"
  echo -e "\n${YELLOW}[ROLLBACK] Restaurando regras do backup ${BACKUP_DIR}...${RESET}"
  for f in "${RULE_FILES[@]}"; do
    if [[ -f "${BACKUP_DIR}/${f}" ]]; then
      cp -p "${BACKUP_DIR}/${f}" "${DEST_DIR}/${f}"
    else
      rm -f "${DEST_DIR}/${f}"
    fi
  done
  echo -e "${YELLOW}[ROLLBACK] Concluído. O wazuh-manager NÃO foi reiniciado.${RESET}"
  exit 1
fi
echo -e "  ${GREEN}[OK]${RESET} wazuh-analysisd -t passou sem erros!"

# 5. Reiniciar wazuh-manager (opcional)
echo -e "\n${CYAN}[5/5] Aplicando alterações no wazuh-manager...${RESET}"
if [[ "${NO_RESTART}" == true ]]; then
  echo -e "  ${YELLOW}[SKIP]${RESET} --no-restart informado; manager não foi reiniciado."
else
  systemctl restart wazuh-manager
  if systemctl is-active --quiet wazuh-manager; then
    echo -e "  ${GREEN}[OK]${RESET} wazuh-manager reiniciado e ativo!"
  else
    echo -e "  ${RED}[FAIL]${RESET} wazuh-manager não ficou ativo após o restart!"
    exit 1
  fi
fi

echo -e "\n${GREEN}${BOLD}Deploy concluído com sucesso!${RESET} Backup mantido em: ${BACKUP_DIR}"
