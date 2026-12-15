# Automação e *Detection-as-Code* (`scripts/`)

Conjunto de scripts Bash desenvolvidos na **Fase 5** do **SOC Home Lab** para operacionalizar o ambiente com práticas de **Engenharia de Detecção (*Detection-as-Code*)**, validação automatizada de regressão e checagem rápida de telemetria ponta a ponta.

## Scripts disponíveis

| Script | Onde executar | Privilégio | Finalidade |
|---|---|---|---|
| [`lab-healthcheck.sh`](lab-healthcheck.sh) | `SIEM01` (`10.10.10.30`) | `root` / `sudo` | Verifica fuso horário (`America/Sao_Paulo`), serviços (`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `grafana-server`), uso de disco/RAM, presença e sintaxe dos 8 XMLs customizados, status dos agentes (`agent_control -l`), erros no `ossec.log` e ausência de alertas de fila cheia (`202`/`203`). |
| [`deploy-rules.sh`](deploy-rules.sh) | `SIEM01` (`10.10.10.30`) | `root` / `sudo` | Sincroniza os 8 arquivos XML de [`detections/wazuh/`](../detections/wazuh/) em `/var/ossec/etc/rules/` com backup com timestamp em `/var/ossec/backup/`, ajusta dono/permissão (`wazuh:wazuh` / `660`), valida com `wazuh-analysisd -t`, executa **rollback automático** em caso de erro e reinicia o `wazuh-manager` (opcionalmente `--no-restart`). |
| [`test-rules.sh`](test-rules.sh) | `SIEM01` (`10.10.10.30`) | `root` / `sudo` | Executa validação global (`wazuh-analysisd -t`) + **10 casos automatizados no `/var/ossec/bin/wazuh-logtest`** em memória isolada (sem poluir o Dashboard), cobrindo casos **positivos (`POS`)** das regras de **análise heurística** (`100510`, `100520`, `100521`, `100530`, `100570`, `100571`) e **negativos / anti-regressão (`NEG`)** do tuning da Fase 4 (`DROP UDP`, `100580`, `100581` vs. `100519` atacante). |
| [`smoke-test-lab.sh`](smoke-test-lab.sh) | `KALI01` (`10.10.10.66`) | usuário comum | Validação ponta a ponta (*smoke test*) na rede isolada `VMnet2` (`10.10.10.0/24`) com **dupla trava de segurança** (confirmação do IP de origem `10.10.10.66` + confirmação interativa `SIM`). Valida conectividade (`WEB01`/`DC01`), detecção `T1046` (`100519` + `100520` em 4 portas TCP: `3306`, `1433`, `1521`, `5432`) e `T1048.003` (`100570` + `100571` via HTTP `POST` sintético). |

---

## Como usar

### 1. No `SIEM01` (Health-Check, Testes de Regressão e Deploy Seguro)

```bash
chmod +x /home/socadmin/cyberlab/scripts/*.sh
sudo /home/socadmin/cyberlab/scripts/lab-healthcheck.sh
sudo /home/socadmin/cyberlab/scripts/test-rules.sh
sudo /home/socadmin/cyberlab/scripts/deploy-rules.sh
```

- **`[POS]` (Caso Positivo):** injeta log de ataque verdadeiro e exige disparo do ID esperado (`expect_id`).
- **`[NEG]` (Caso Negativo):** injeta falso positivo conhecido da Fase 4 e exige que seja suprimido (`level="0"`, ex.: `100580`/`100581`) ou não acione o ID proibido (`forbid_id`).
- **`[PASS]` / `[FAIL]`:** veredito do teste — `[PASS]` indica que o motor de regras se comportou exatamente como esperado (seja alertando em `POS` ou suprimindo em `NEG`). Retorna código de saída `0` apenas se todos os casos passarem.

> **Nota técnica:** regras baseadas em `windows_eventchannel` (`100531`, `100540`–`100541`, `100550`–`100553`, `100560`–`100564`, `100572`–`100574`, `100582`–`100586`) e `rootcheck` (`100587`) têm sua sintaxe XML e expressões PCRE2 validadas por `wazuh-analysisd -t` no `test-rules.sh` e validação comportamental ao vivo nos respectivos cenários da Fase 3 e na Fase 4.

### 2. No `KALI01` (*Smoke Test* Ponta a Ponta)

```bash
chmod +x ~/smoke-test-lab.sh
~/smoke-test-lab.sh
```

Ao final, o script imprime a janela ISO-8601 e o comando exato de verificação no `SIEM01` (`alerts.json`) para confirmar os disparos em tempo real.
