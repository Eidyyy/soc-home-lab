# Detecção de varredura de portas (T1046) via `pfirewall.log` no Wazuh

Artefatos desenvolvidos e validados no **SOC Home Lab** para o cenário **01 — T1046 (Network Service Discovery)**, Rodada 2, usando **análise heurística** sobre eventos de descarte do Windows Firewall.

## Arquivos

| Arquivo | Onde instalar | Função |
|---|---|---|
| [`../../configs/wazuh/agent-localfile-pfirewall.xml`](../../configs/wazuh/agent-localfile-pfirewall.xml) | `C:\Program Files (x86)\ossec-agent\ossec.conf` (`DC01` e `WIN11-CLI01`) | Instrui o agente Wazuh a monitorar o `pfirewall.log` em formato `syslog` |
| [`windows-firewall_rules.xml`](windows-firewall_rules.xml) | `/var/ossec/etc/rules/windows-firewall_rules.xml` (`SIEM01`) | Regra customizada `100510` (nível 10, MITRE `T1046`) |
| [`amostra-pfirewall.log`](amostra-pfirewall.log) | Uso local no `wazuh-logtest` (`SIEM01`) | Linhas de teste para validar decoder nativo e disparo da regra `100510` |

## Por que não existe decoder customizado

Durante a validação com `/var/ossec/bin/wazuh-logtest`, foi confirmado que o Wazuh **já possui decoder nativo** para o `pfirewall.log`:
- **Decoder pai:** `windows-date-format`
- **Decoder filho:** `windows-firewall`
- **Regra nativa associada a descartes (`DROP`):** `4101` (`"Firewall drop event"`, nível 5, em `0900-firewall_rules.xml`)

A regra `4101` possui `<options>no_log</options>` (não grava alerta individual em `alerts.json`), mas continua sendo processada em memória e serve de gatilho (`<if_matched_sid>4101</if_matched_sid>`) para regras de correlação — exatamente como faz a `100510`.

## 1. Configuração nos agentes Windows (`DC01` e `WIN11-CLI01`)

1. Garantir que a GPO `GPO-SOC-Firewall-Log` esteja aplicada e que o diretório `C:\Windows\System32\LogFiles\Firewall\` exista (no `DC01` foi necessário criar a pasta manualmente para o log começar a ser gravado).
2. Validar a política efetiva no PowerShell (como Administrador):

```powershell
Get-NetFirewallProfile -PolicyStore ActiveStore |
  Select-Object Name, Enabled, LogAllowed, LogBlocked, LogMaxSizeKilobytes
```

3. Adicionar o bloco `<localfile>` de [`configs/wazuh/agent-localfile-pfirewall.xml`](../../configs/wazuh/agent-localfile-pfirewall.xml) dentro de `<ossec_config>` em `C:\Program Files (x86)\ossec-agent\ossec.conf`.
4. Reiniciar o serviço do agente (no ambiente do lab, `Restart-Service WazuhSvc` retornou `"Cannot stop WazuhSvc"`, enquanto `net stop`/`net start` funcionou normalmente):

```powershell
net stop WazuhSvc
net start WazuhSvc
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30 | Select-String "pfirewall|firewall"
```

> No lab, o caminho `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` foi lido diretamente pelo agente sem necessidade de `Sysnative`.

## 2. Instalação no manager (`SIEM01`)

```bash
sudo cp windows-firewall_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/windows-firewall_rules.xml
sudo chmod 660 /var/ossec/etc/rules/windows-firewall_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

## 3. Validação no `wazuh-logtest`

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Cole as linhas de [`amostra-pfirewall.log`](amostra-pfirewall.log) uma a uma na mesma sessão:
- Linhas `DROP TCP` casam com o decoder nativo `windows-firewall` e disparam a regra nativa `4101` *(nota: o `wazuh-logtest` exibe "Alert to be generated" para a `4101`, mas em produção ela não grava alerta por causa de `<options>no_log</options>`)*.
- Ao atingir **3 portas de destino distintas** (`different_dstport`) para o mesmo `srcip` e `dstip` em até 120 segundos, dispara a regra **`100510`** (nível 10, MITRE `T1046`).

## 4. Notas de calibração e tuning (Fase 4)

- **Limiar propositalmente baixo (`frequency="3"`, `timeframe="120"`):** nos testes do lab com `nmap -sS -Pn -p-` (~65.535 portas), o `pfirewall.log` registrou apenas **8 linhas `DROP`** no `DC01` e **18** no `WIN11-CLI01`, o que fez a regra nativa `4151` (18 `DROP` em 45 s) não disparar. Isso reforça que o log do Windows Firewall sozinho oferece visibilidade parcial e deve ser complementado por sensor de rede (Suricata, planejado para a Rodada 3).
- **Duplicidade de alerta no `WIN11-CLI01`:** o uso de `ignore="60"` reduziria disparos repetidos no mesmo scan, mas foi mantido sem `ignore` nesta etapa como caso documentado de tuning para a Fase 4.
- **Possível falso positivo:** clientes legítimos bloqueados em múltiplas portas do mesmo servidor podem disparar a `100510`; mitigar em produção com lista de exclusão/limiar ajustado ao perfil da rede.
